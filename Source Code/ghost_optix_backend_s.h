// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Christopher Maniut (Void-Compute)

/*
   ghost_optix_backend_s.h — Backend S: CPU software ray tracing.

   This is a *real* software RT fallback, not a shape shim. It is driven by the
   same OptiX host ABI as Backend H (HIP/ZLUDA) and Backend V (Vulkan RT):

     optixAccelBuild  -> copy triangle BLAS into host arrays (ghost_backend_s_accel_build)
     optixLaunch      -> read a GhostSoftLaunchParams block, trace primary and
                         shadow rays on the CPU, write RGBA float pixels back
                         (ghost_backend_s_launch)

   Geometry ownership stays with the accelerator record: Backend S snapshots the
   vertex/index data at build time, so the host arrays remain valid for every
   subsequent launch. App PTX is not interpreted; shading is the built-in
   face-coloured Lambert + shadow + sky model described in ghost_soft_launch.h.

   Device-pointer handling: buffers are read/written with a direct memcpy when
   they are host-accessible (the laptop / fake-CUDA path), and through the
   process' nvcuda.dll cuMemcpyDtoH/HtoD when they are real device allocations
   (the AMD rig through ZLUDA). Nothing is assumed about the CUDA ABI beyond
   those two standard entry points.
*/
#pragma once
#ifndef GHOST_OPTIX_BACKEND_S_H
#define GHOST_OPTIX_BACKEND_S_H

#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <vector>

#include "optix_abi.h"
#include "ghost_soft_launch.h"

extern void gh_blog(const char* fmt, ...);

/* ======================================================================
   1. device <-> host pointer access
   ====================================================================== */

typedef int (WINAPI* GhSCuMemcpyDtoH)(void* dst, unsigned long long src, size_t n);
typedef int (WINAPI* GhSCuMemcpyHtoD)(unsigned long long dst, const void* src, size_t n);

static HMODULE gh_s_nvcuda_handle() {
    static HMODULE h = NULL;
    static int tried = 0;
    if (!tried) {
        tried = 1;
        h = GetModuleHandleA("nvcuda.dll");
        if (!h) h = LoadLibraryA("nvcuda.dll");
        if (!h) {
            char p[MAX_PATH];
            if (GetEnvironmentVariableA("GHOST_ZLUDA_DLL", p, MAX_PATH)) h = LoadLibraryA(p);
        }
    }
    return h;
}
static GhSCuMemcpyDtoH gh_s_cu_d2h() {
    static GhSCuMemcpyDtoH f = NULL;
    static int tried = 0;
    if (!tried) {
        tried = 1;
        HMODULE h = gh_s_nvcuda_handle();
        if (h) {
            f = (GhSCuMemcpyDtoH)GetProcAddress(h, "cuMemcpyDtoH_v2");
            if (!f) f = (GhSCuMemcpyDtoH)GetProcAddress(h, "cuMemcpyDtoH");
        }
    }
    return f;
}
static GhSCuMemcpyHtoD gh_s_cu_h2d() {
    static GhSCuMemcpyHtoD f = NULL;
    static int tried = 0;
    if (!tried) {
        tried = 1;
        HMODULE h = gh_s_nvcuda_handle();
        if (h) {
            f = (GhSCuMemcpyHtoD)GetProcAddress(h, "cuMemcpyHtoD_v2");
            if (!f) f = (GhSCuMemcpyHtoD)GetProcAddress(h, "cuMemcpyHtoD");
        }
    }
    return f;
}

/* POD-only SEH probes: keep C++ objects out of these functions (C2712). */
static int gh_s_memcpy_probe(void* dst, const void* src, size_t n) {
    __try { memcpy(dst, src, n); return 1; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}

/* Read from a CUdeviceptr that may be host memory or real device memory. */
static int gh_s_read(unsigned long long src, void* dst, size_t n) {
    if (!src || !dst || !n) return 0;
    if (gh_s_memcpy_probe(dst, (const void*)(uintptr_t)src, n)) return 1;
    GhSCuMemcpyDtoH f = gh_s_cu_d2h();
    if (f && f(dst, src, n) == 0) return 1;
    gh_blog("BS: read failed ptr=0x%llx n=%zu", src, n);
    return 0;
}

/* Write to a CUdeviceptr that may be host memory or real device memory. */
static int gh_s_write(unsigned long long dst, const void* src, size_t n) {
    if (!dst || !src || !n) return 0;
    if (gh_s_memcpy_probe((void*)(uintptr_t)dst, src, n)) return 1;
    GhSCuMemcpyHtoD f = gh_s_cu_h2d();
    if (f && f(dst, src, n) == 0) return 1;
    gh_blog("BS: write failed ptr=0x%llx n=%zu", dst, n);
    return 0;
}

/* ======================================================================
   2. accelerator records
   ====================================================================== */

struct GhSTri {
    float a[3], b[3], c[3];
    float n[3];
};
struct GhSAccel {
    std::vector<GhSTri> tris;
    float bmin[3];
    float bmax[3];
    unsigned long long handle;
};

static std::vector<GhSAccel*> gSAccels;

static GhSAccel* gh_s_find_accel(unsigned long long handle) {
    for (size_t i = 0; i < gSAccels.size(); i++)
        if (gSAccels[i] && gSAccels[i]->handle == handle) return gSAccels[i];
    /* single-scene convenience: tolerate a handle that was converted/relocated */
    if (gSAccels.size() == 1) return gSAccels[0];
    return NULL;
}

static void gh_s_face_normal(const float a[3], const float b[3], const float c[3], float n[3]) {
    float e1[3] = { b[0]-a[0], b[1]-a[1], b[2]-a[2] };
    float e2[3] = { c[0]-a[0], c[1]-a[1], c[2]-a[2] };
    n[0] = e1[1]*e2[2] - e1[2]*e2[1];
    n[1] = e1[2]*e2[0] - e1[0]*e2[2];
    n[2] = e1[0]*e2[1] - e1[1]*e2[0];
    float l = sqrtf(n[0]*n[0] + n[1]*n[1] + n[2]*n[2]);
    if (l > 1e-20f) { n[0] /= l; n[1] /= l; n[2] /= l; }
}

static void gh_s_half_to_float(unsigned short h, float* out) {
    unsigned int sign = (h >> 15) & 1u;
    unsigned int exp  = (h >> 10) & 0x1Fu;
    unsigned int mant = h & 0x3FFu;
    unsigned int bits;
    if (exp == 0) {
        if (mant == 0) bits = sign << 31;
        else {
            exp = 127 - 15 + 1;
            while (!(mant & 0x400u)) { mant <<= 1; exp--; }
            mant &= 0x3FFu;
            bits = (sign << 31) | (exp << 23) | (mant << 13);
        }
    } else if (exp == 0x1F) {
        bits = (sign << 31) | 0x7F800000u | (mant << 13);
    } else {
        bits = (sign << 31) | ((exp - 15 + 127) << 23) | (mant << 13);
    }
    memcpy(out, &bits, 4);
}

/* Append every triangle of one OptixBuildInputTriangleArray to `acc`. */
static int gh_s_add_triangle_input(const OptixBuildInputTriangleArray* ta, GhSAccel* acc) {
    if (!ta || !ta->vertexBuffers || !ta->numVertices) return 0;

    unsigned vfmt = (unsigned)ta->vertexFormat;
    size_t vElem;
    if      (vfmt == 0x2121u) vElem = 12;   /* FLOAT3 */
    else if (vfmt == 0x2123u) vElem = 6;    /* HALF3  */
    else if (vfmt == 0x2125u) vElem = 6;    /* SNORM16_3 */
    else { gh_blog("BS: vertex format 0x%x unsupported", vfmt); return 0; }

    size_t vStride = ta->vertexStrideInBytes ? ta->vertexStrideInBytes : vElem;
    if (vStride < vElem) { gh_blog("BS: vertex stride %zu < element %zu", vStride, vElem); return 0; }

    size_t vBytes = (size_t)ta->numVertices * vStride;
    if (vBytes > (size_t)512 * 1024 * 1024) { gh_blog("BS: vertex buffer too large (%zu)", vBytes); return 0; }
    std::vector<unsigned char> verts(vBytes);
    if (!gh_s_read((unsigned long long)ta->vertexBuffers[0], verts.data(), vBytes)) return 0;

    unsigned nTris = 0;
    unsigned ifmt = (unsigned)ta->indexFormat;
    std::vector<unsigned int> idx;
    if (ta->indexBuffer && ta->numIndexTriplets) {
        nTris = ta->numIndexTriplets;
        if (ifmt == 0x2103u) {              /* UNSIGNED_INT3 */
            size_t stride = ta->indexStrideInBytes ? ta->indexStrideInBytes : 12;
            std::vector<unsigned char> raw((size_t)nTris * stride);
            if (!gh_s_read((unsigned long long)ta->indexBuffer, raw.data(), raw.size())) return 0;
            idx.resize((size_t)nTris * 3);
            for (unsigned t = 0; t < nTris; t++)
                memcpy(&idx[(size_t)t * 3], raw.data() + (size_t)t * stride, 12);
        } else if (ifmt == 0x2102u) {       /* UNSIGNED_SHORT3 */
            size_t stride = ta->indexStrideInBytes ? ta->indexStrideInBytes : 6;
            std::vector<unsigned char> raw((size_t)nTris * stride);
            if (!gh_s_read((unsigned long long)ta->indexBuffer, raw.data(), raw.size())) return 0;
            idx.resize((size_t)nTris * 3);
            for (unsigned t = 0; t < nTris; t++) {
                unsigned short s[3];
                memcpy(s, raw.data() + (size_t)t * stride, 6);
                idx[(size_t)t * 3 + 0] = s[0];
                idx[(size_t)t * 3 + 1] = s[1];
                idx[(size_t)t * 3 + 2] = s[2];
            }
        } else {
            gh_blog("BS: index format 0x%x unsupported", ifmt);
            return 0;
        }
    } else {
        nTris = ta->numVertices / 3;
        idx.resize((size_t)nTris * 3);
        for (unsigned i = 0; i < nTris * 3; i++) idx[i] = i;
    }

    size_t before = acc->tris.size();
    acc->tris.reserve(before + nTris);
    for (unsigned t = 0; t < nTris; t++) {
        unsigned i0 = idx[(size_t)t * 3 + 0];
        unsigned i1 = idx[(size_t)t * 3 + 1];
        unsigned i2 = idx[(size_t)t * 3 + 2];
        if (i0 >= ta->numVertices || i1 >= ta->numVertices || i2 >= ta->numVertices) continue;

        float p[3][3];
        unsigned ii[3] = { i0, i1, i2 };
        for (int k = 0; k < 3; k++) {
            const unsigned char* src = verts.data() + (size_t)ii[k] * vStride;
            if (vfmt == 0x2121u) {
                memcpy(p[k], src, 12);
            } else if (vfmt == 0x2123u) {
                unsigned short hs[3]; memcpy(hs, src, 6);
                gh_s_half_to_float(hs[0], &p[k][0]);
                gh_s_half_to_float(hs[1], &p[k][1]);
                gh_s_half_to_float(hs[2], &p[k][2]);
            } else { /* SNORM16_3 */
                short ss[3]; memcpy(ss, src, 6);
                for (int c = 0; c < 3; c++) {
                    float v = (float)ss[c] / 32767.0f;
                    p[k][c] = v < -1.0f ? -1.0f : v;
                }
            }
        }
        GhSTri tri;
        memcpy(tri.a, p[0], 12);
        memcpy(tri.b, p[1], 12);
        memcpy(tri.c, p[2], 12);
        gh_s_face_normal(tri.a, tri.b, tri.c, tri.n);
        acc->tris.push_back(tri);
    }

    gh_blog("BS: triangle input +%zu tris (verts=%u fmt=0x%x stride=%zu)",
            acc->tris.size() - before, ta->numVertices, vfmt, vStride);
    return acc->tris.size() > before;
}

extern "C" int __cdecl ghost_backend_s_accel_build(const OptixBuildInput* bi, unsigned n,
                                                   unsigned long long handle, void** outRec)
{
    if (outRec) *outRec = NULL;
    if (!bi || !n) return 0;

    GhSAccel* acc = new GhSAccel();
    acc->handle = handle;
    acc->bmin[0] = acc->bmin[1] = acc->bmin[2] =  1e30f;
    acc->bmax[0] = acc->bmax[1] = acc->bmax[2] = -1e30f;

    unsigned triInputs = 0;
    for (unsigned i = 0; i < n; i++) {
        const OptixBuildInput* b = &bi[i];
        if (b->type == 0x2141u) {
            if (gh_s_add_triangle_input(&b->triangleArray, acc)) triInputs++;
        } else if (b->type == 0x2143u || b->type == 0x2144u) {
            gh_blog("BS: instance input bi[%u] not supported by Backend S v1 (build the child BLAS directly)", i);
        } else if (b->type == 0x2142u) {
            gh_blog("BS: custom-primitive input bi[%u] not supported by Backend S v1", i);
        } else {
            gh_blog("BS: build input bi[%u] type=0x%x not supported", i, (unsigned)b->type);
        }
    }

    if (acc->tris.empty()) {
        gh_blog("BS: accel build produced no triangles");
        delete acc;
        return 0;
    }

    for (size_t t = 0; t < acc->tris.size(); t++) {
        const GhSTri* tr = &acc->tris[t];
        const float* pts[3] = { tr->a, tr->b, tr->c };
        for (int k = 0; k < 3; k++)
            for (int c = 0; c < 3; c++) {
                if (pts[k][c] < acc->bmin[c]) acc->bmin[c] = pts[k][c];
                if (pts[k][c] > acc->bmax[c]) acc->bmax[c] = pts[k][c];
            }
    }

    gSAccels.push_back(acc);
    gh_blog("BS: accel %p handle=0x%llx tris=%zu bounds=(%.2f %.2f %.2f)-(%.2f %.2f %.2f)",
            acc, handle, acc->tris.size(),
            acc->bmin[0], acc->bmin[1], acc->bmin[2],
            acc->bmax[0], acc->bmax[1], acc->bmax[2]);
    if (outRec) *outRec = acc;
    return 1;
}

/* ======================================================================
   3. CPU traversal
   ====================================================================== */

static int gh_s_tri_hit(const GhSTri* tr, const float o[3], const float d[3],
                        float tmin, float tmax, float* tOut)
{
    const float* a = tr->a;
    float e1[3] = { tr->b[0]-a[0], tr->b[1]-a[1], tr->b[2]-a[2] };
    float e2[3] = { tr->c[0]-a[0], tr->c[1]-a[1], tr->c[2]-a[2] };
    float pv[3] = {
        d[1]*e2[2] - d[2]*e2[1],
        d[2]*e2[0] - d[0]*e2[2],
        d[0]*e2[1] - d[1]*e2[0]
    };
    float det = e1[0]*pv[0] + e1[1]*pv[1] + e1[2]*pv[2];
    if (det > -1e-12f && det < 1e-12f) return 0;
    float inv = 1.0f / det;
    float tv[3] = { o[0]-a[0], o[1]-a[1], o[2]-a[2] };
    float u = (tv[0]*pv[0] + tv[1]*pv[1] + tv[2]*pv[2]) * inv;
    if (u < 0.0f || u > 1.0f) return 0;
    float qv[3] = {
        tv[1]*e1[2] - tv[2]*e1[1],
        tv[2]*e1[0] - tv[0]*e1[2],
        tv[0]*e1[1] - tv[1]*e1[0]
    };
    float v = (d[0]*qv[0] + d[1]*qv[1] + d[2]*qv[2]) * inv;
    if (v < 0.0f || u + v > 1.0f) return 0;
    float t = (e2[0]*qv[0] + e2[1]*qv[1] + e2[2]*qv[2]) * inv;
    if (t <= tmin || t >= tmax) return 0;
    *tOut = t;
    return 1;
}

static int gh_s_closest(const GhSAccel* acc, const float o[3], const float d[3],
                        float tmin, float tmax, float* tHit, const GhSTri** triHit)
{
    int found = 0;
    float best = tmax;
    for (size_t i = 0; i < acc->tris.size(); i++) {
        float t;
        if (gh_s_tri_hit(&acc->tris[i], o, d, tmin, best, &t)) {
            best = t;
            *tHit = t;
            *triHit = &acc->tris[i];
            found = 1;
        }
    }
    return found;
}

static int gh_s_any(const GhSAccel* acc, const float o[3], const float d[3],
                    float tmin, float tmax)
{
    for (size_t i = 0; i < acc->tris.size(); i++) {
        float t;
        if (gh_s_tri_hit(&acc->tris[i], o, d, tmin, tmax, &t)) return 1;
    }
    return 0;
}

/* Analytic ground plane (y = groundY). Not part of the acceleration structure:
   it is a shading feature, so primitive indices stay untouched. */
static int gh_s_ground_hit(const GhostSoftLaunchParams* p, const float o[3], const float d[3],
                           float tmin, float tmax, float* tOut)
{
    if (!p->groundEnabled) return 0;
    if (fabsf(d[1]) < 1e-8f) return 0;
    float t = (p->groundY - o[1]) / d[1];
    if (t <= tmin || t >= tmax) return 0;
    *tOut = t;
    return 1;
}

/* ======================================================================
   4. camera + shading
   ====================================================================== */

static void gh_s_normalize(float v[3]) {
    float l = sqrtf(v[0]*v[0] + v[1]*v[1] + v[2]*v[2]);
    if (l > 1e-20f) { v[0] /= l; v[1] /= l; v[2] /= l; }
}

/* one of six cube-ish face colours, chosen by the dominant normal axis */
static const float kSFaceColor[6][3] = {
    { 0.92f, 0.24f, 0.20f },  /* +X red     */
    { 0.18f, 0.62f, 0.92f },  /* -X blue    */
    { 0.28f, 0.82f, 0.36f },  /* +Y green   */
    { 0.88f, 0.34f, 0.86f },  /* -Y magenta */
    { 0.96f, 0.76f, 0.20f },  /* +Z yellow  */
    { 0.92f, 0.92f, 0.94f }   /* -Z white   */
};

static int gh_s_face_of(const float n[3]) {
    float ax = fabsf(n[0]), ay = fabsf(n[1]), az = fabsf(n[2]);
    if (ax >= ay && ax >= az) return n[0] >= 0.0f ? 0 : 1;
    if (ay >= az)             return n[1] >= 0.0f ? 2 : 3;
    return n[2] >= 0.0f ? 4 : 5;
}

static void gh_s_camera_ray(const GhostSoftLaunchParams* p, unsigned x, unsigned y,
                            unsigned jitter, float dir[3])
{
    float w = (float)(p->width ? p->width : 1);
    float h = (float)(p->height ? p->height : 1);
    float aspect = w / h;
    float fov = p->fovYDeg > 0.0f ? p->fovYDeg : 45.0f;
    float tanHalf = tanf(fov * 0.5f * 3.14159265358979323846f / 180.0f);

    static const float kJit[8][2] = {
        { 0.125f, 0.375f }, { 0.375f, 0.875f }, { 0.625f, 0.125f }, { 0.875f, 0.625f },
        { 0.250f, 0.750f }, { 0.750f, 0.250f }, { 0.500f, 0.500f }, { 0.062f, 0.937f }
    };
    float jx = kJit[jitter & 7u][0];
    float jy = kJit[jitter & 7u][1];

    float sx = (((float)x + jx) / w * 2.0f - 1.0f) * tanHalf * aspect;
    float sy = (1.0f - ((float)y + jy) / h * 2.0f) * tanHalf;

    dir[0] = p->camFwd[0] + p->camRight[0] * sx + p->camUp[0] * sy;
    dir[1] = p->camFwd[1] + p->camRight[1] * sx + p->camUp[1] * sy;
    dir[2] = p->camFwd[2] + p->camRight[2] * sx + p->camUp[2] * sy;
    gh_s_normalize(dir);
}

/* ======================================================================
   5. launch
   ====================================================================== */

/* Shadow visibility at a shading point. One ray gives a crisp shadow and keeps
   the CPU path fast; a cone-jittered multi-sample version is the natural place
   to add soft shadows later. */
static float gh_s_visibility(const GhSAccel* acc, const float pos[3], const float n[3],
                             const float L[3], unsigned x, unsigned y, unsigned s)
{
    (void)x; (void)y; (void)s;
    float so[3] = { pos[0] + n[0]*1e-3f, pos[1] + n[1]*1e-3f, pos[2] + n[2]*1e-3f };
    return gh_s_any(acc, so, L, 1e-3f, 1e30f) ? 0.0f : 1.0f;
}

static void gh_s_shade(const GhSAccel* acc, const GhostSoftLaunchParams* p,
                       const float o[3], const float d[3], float t,
                       const GhSTri* tri, const float l[3],
                       unsigned px, unsigned py, unsigned s, float out[3])
{
    const float* base = kSFaceColor[gh_s_face_of(tri->n)];
    float n[3] = { tri->n[0], tri->n[1], tri->n[2] };
    if (n[0]*d[0] + n[1]*d[1] + n[2]*d[2] > 0.0f) {
        n[0] = -n[0]; n[1] = -n[1]; n[2] = -n[2];
    }

    float ndl = n[0]*l[0] + n[1]*l[1] + n[2]*l[2];
    if (ndl < 0.0f) ndl = 0.0f;

    float lit = 1.0f;
    if ((p->flags & GHOST_SOFT_FLAG_SHADOWS) && ndl > 0.0f) {
        float pos[3] = {
            o[0] + d[0]*t + n[0]*1e-3f,
            o[1] + d[1]*t + n[1]*1e-3f,
            o[2] + d[2]*t + n[2]*1e-3f
        };
        lit = gh_s_visibility(acc, pos, n, l, px, py, s);
    }

    float amb = p->ambient > 0.0f ? p->ambient : 0.18f;
    if (amb > 0.95f) amb = 0.95f;
    float diff = (1.0f - amb) * ndl * lit;

    float lc[3] = { p->lightColor[0], p->lightColor[1], p->lightColor[2] };
    if (lc[0] <= 0.0f && lc[1] <= 0.0f && lc[2] <= 0.0f) { lc[0] = lc[1] = lc[2] = 1.0f; }

    /* Blinn-Phong specular, enough to read the cube's shape. */
    float view[3] = { -d[0], -d[1], -d[2] };
    float hv[3] = { l[0] + view[0], l[1] + view[1], l[2] + view[2] };
    gh_s_normalize(hv);
    float ndh = n[0]*hv[0] + n[1]*hv[1] + n[2]*hv[2];
    if (ndh < 0.0f) ndh = 0.0f;
    float spec = powf(ndh, 40.0f) * 0.35f * lit;

    for (int c = 0; c < 3; c++)
        out[c] = base[c] * (amb * 0.65f + diff * lc[c]) + spec * lc[c];
}

/* Ground plane shading: neutral albedo, optional checker, receives cast
   shadows from the real geometry. Returns 1 when the point is lit. */
static int gh_s_shade_ground(const GhSAccel* acc, const GhostSoftLaunchParams* p,
                             const float o[3], const float d[3], float t,
                             const float l[3], unsigned px, unsigned py, unsigned s,
                             float out[3])
{
    float pos[3] = { o[0] + d[0]*t, o[1] + d[1]*t, o[2] + d[2]*t };

    float base[3] = { 0.62f, 0.62f, 0.64f };
    if (p->groundColor[0] + p->groundColor[1] + p->groundColor[2] > 0.0f) {
        base[0] = p->groundColor[0];
        base[1] = p->groundColor[1];
        base[2] = p->groundColor[2];
    }
    if (p->groundChecker) {
        float s = p->groundScale > 0.0f ? p->groundScale : 1.0f;
        int cx = (int)floorf(pos[0] / s);
        int cz = (int)floorf(pos[2] / s);
        if (((cx + cz) & 1) != 0) { base[0] *= 0.72f; base[1] *= 0.72f; base[2] *= 0.72f; }
    }

    float n[3] = { 0.0f, 1.0f, 0.0f };
    float ndl = n[0]*l[0] + n[1]*l[1] + n[2]*l[2];
    if (ndl < 0.0f) ndl = 0.0f;

    float vis = 1.0f;
    if ((p->flags & GHOST_SOFT_FLAG_SHADOWS) && ndl > 0.0f)
        vis = gh_s_visibility(acc, pos, n, l, px, py, s);

    float amb = p->ambient > 0.0f ? p->ambient : 0.18f;
    if (amb > 0.95f) amb = 0.95f;
    float diff = (1.0f - amb) * ndl * vis;

    float lc[3] = { p->lightColor[0], p->lightColor[1], p->lightColor[2] };
    if (lc[0] <= 0.0f && lc[1] <= 0.0f && lc[2] <= 0.0f) { lc[0] = lc[1] = lc[2] = 1.0f; }

    for (int c = 0; c < 3; c++)
        out[c] = base[c] * (amb * 0.65f + diff * lc[c]);
    return vis > 0.5f ? 1 : 0;
}

extern "C" int __cdecl ghost_backend_s_launch(unsigned long long paramsPtr, size_t paramsSz,
                                              unsigned launchW, unsigned launchH, unsigned launchD)
{
    GhostSoftLaunchParams p;
    memset(&p, 0, sizeof p);
    size_t want = paramsSz < sizeof(p) ? paramsSz : sizeof(p);
    if (want < sizeof(unsigned) * 6) { gh_blog("BS: params too small (%zu)", paramsSz); return 0; }
    if (!gh_s_read(paramsPtr, &p, want)) return 0;
    if (p.magic != GHOST_SOFT_LAUNCH_MAGIC) {
        gh_blog("BS: no GhostSoftLaunchParams magic at params start (got 0x%08x)", p.magic);
        return 0;
    }
    if (p.version != GHOST_SOFT_LAUNCH_VERSION)
        gh_blog("BS: protocol version %u (expected %u), continuing", p.version, GHOST_SOFT_LAUNCH_VERSION);

    unsigned w = p.width ? p.width : launchW;
    unsigned h = p.height ? p.height : launchH;
    if (!w || !h) { gh_blog("BS: zero launch dimensions"); return 0; }
    if ((size_t)w * h > (size_t)64 * 1024 * 1024) { gh_blog("BS: image too large %ux%u", w, h); return 0; }
    if (p.width && p.width != launchW) gh_blog("BS: params width %u != launch width %u (using params)", p.width, launchW);
    if (p.height && p.height != launchH) gh_blog("BS: params height %u != launch height %u (using params)", p.height, launchH);
    if (launchD > 1) gh_blog("BS: launch depth %u ignored (2D image)", launchD);

    GhSAccel* acc = gh_s_find_accel(p.traversable);
    if (!acc) { gh_blog("BS: no accelerator for handle 0x%llx (built=%zu)", p.traversable, gSAccels.size()); return 0; }

    /* camera defaults */
    if (p.camFwd[0] == 0.0f && p.camFwd[1] == 0.0f && p.camFwd[2] == 0.0f) {
        p.camFwd[0] = 0.0f; p.camFwd[1] = 0.0f; p.camFwd[2] = -1.0f;
    }
    if (p.camRight[0] == 0.0f && p.camRight[1] == 0.0f && p.camRight[2] == 0.0f) {
        p.camRight[0] = 1.0f; p.camRight[1] = 0.0f; p.camRight[2] = 0.0f;
    }
    if (p.camUp[0] == 0.0f && p.camUp[1] == 0.0f && p.camUp[2] == 0.0f) {
        p.camUp[0] = 0.0f; p.camUp[1] = 1.0f; p.camUp[2] = 0.0f;
    }
    gh_s_normalize(p.camFwd);
    gh_s_normalize(p.camRight);
    gh_s_normalize(p.camUp);

    unsigned spp = p.samples ? p.samples : 1;
    if (spp > 8) { gh_blog("BS: samples %u clamped to 8", spp); spp = 8; }

    float exposure = p.exposure > 0.0f ? p.exposure : 1.0f;
    float skyTop[3]    = { p.skyTop[0],    p.skyTop[1],    p.skyTop[2]    };
    float skyBottom[3] = { p.skyBottom[0], p.skyBottom[1], p.skyBottom[2] };
    if (skyTop[0] + skyTop[1] + skyTop[2] <= 0.0f) { skyTop[0] = 0.16f; skyTop[1] = 0.30f; skyTop[2] = 0.55f; }
    if (skyBottom[0] + skyBottom[1] + skyBottom[2] <= 0.0f) { skyBottom[0] = 0.72f; skyBottom[1] = 0.78f; skyBottom[2] = 0.86f; }

    unsigned long long t0 = GetTickCount64();
    std::vector<float> img((size_t)w * h * 4, 0.0f);
    std::vector<float> depth((size_t)w * h, 0.0f);
    unsigned long long hitPixels = 0, shadowed = 0, groundPixels = 0;

    float L[3] = { p.lightDir[0], p.lightDir[1], p.lightDir[2] };
    if (L[0]*L[0] + L[1]*L[1] + L[2]*L[2] < 1e-12f) { L[0] = 0.35f; L[1] = 0.80f; L[2] = 0.48f; }
    gh_s_normalize(L);

    for (unsigned y = 0; y < h; y++) {
        for (unsigned x = 0; x < w; x++) {
            float sum[3] = { 0.0f, 0.0f, 0.0f };
            float depthAcc = 0.0f;
            unsigned depthCount = 0;
            for (unsigned s = 0; s < spp; s++) {
                float d[3];
                gh_s_camera_ray(&p, x, y, s, d);
                float t = 0.0f;
                const GhSTri* tri = NULL;
                int hitGeo = gh_s_closest(acc, p.camPos, d, 0.0f, 1e30f, &t, &tri);
                float tg = 0.0f;
                int hitGround = gh_s_ground_hit(&p, p.camPos, d, 0.0f,
                                                hitGeo ? t : 1e30f, &tg);
                if (hitGround) {
                    float c[3];
                    int lit = gh_s_shade_ground(acc, &p, p.camPos, d, tg, L, x, y, s, c);
                    sum[0] += c[0]; sum[1] += c[1]; sum[2] += c[2];
                    depthAcc += tg; depthCount++;
                    groundPixels++;
                    if (!lit) shadowed++;
                } else if (hitGeo) {
                    float c[3];
                    gh_s_shade(acc, &p, p.camPos, d, t, tri, L, x, y, s, c);
                    sum[0] += c[0]; sum[1] += c[1]; sum[2] += c[2];
                    depthAcc += t; depthCount++;
                } else {
                    float k = d[1] * 0.5f + 0.5f;
                    if (k < 0.0f) k = 0.0f; if (k > 1.0f) k = 1.0f;
                    sum[0] += skyBottom[0] + (skyTop[0] - skyBottom[0]) * k;
                    sum[1] += skyBottom[1] + (skyTop[1] - skyBottom[1]) * k;
                    sum[2] += skyBottom[2] + (skyTop[2] - skyBottom[2]) * k;
                }
            }
            float inv = 1.0f / (float)spp;
            size_t o = ((size_t)y * w + x) * 4;
            for (int c = 0; c < 3; c++) {
                float v = sum[c] * inv * exposure;
                if (v < 0.0f) v = 0.0f;
                v = powf(v, 1.0f / 2.2f);
                if (v > 1.0f) v = 1.0f;
                img[o + c] = v;
            }
            img[o + 3] = 1.0f;
            if (depthCount) { depth[(size_t)y * w + x] = depthAcc / (float)depthCount; hitPixels++; }
        }
    }

    if (!gh_s_write(p.colorBuffer, img.data(), img.size() * sizeof(float))) return 0;
    if ((p.flags & GHOST_SOFT_FLAG_DEPTH) && p.depthBuffer) {
        if (!gh_s_write(p.depthBuffer, depth.data(), depth.size() * sizeof(float))) return 0;
    }

    unsigned long long ms = GetTickCount64() - t0;
    gh_blog("BS: rendered %ux%u %uspp tris=%zu in %llums (hit=%llu/%llu, shadows=%s, ground=%s)",
            w, h, spp, acc->tris.size(), ms, hitPixels, (unsigned long long)w * h,
            (p.flags & GHOST_SOFT_FLAG_SHADOWS) ? "on" : "off",
            p.groundEnabled ? "on" : "off");
    if (p.groundEnabled)
        gh_blog("BS: ground y=%.2f samples=%llu shadowed=%llu (%.1f%%)",
                p.groundY, groundPixels,
                shadowed, groundPixels ? 100.0 * (double)shadowed / (double)groundPixels : 0.0);
    return 1;
}

/* Small host-only sanity check used by the cube test's --selftest path. */
extern "C" __declspec(dllexport) int __cdecl ghost_backend_s_selftest()
{
    float verts[8][3] = {
        { -1,-1,-1 }, { 1,-1,-1 }, { 1, 1,-1 }, { -1, 1,-1 },
        { -1,-1, 1 }, { 1,-1, 1 }, { 1, 1, 1 }, { -1, 1, 1 }
    };
    unsigned idx[36] = {
        0,1,2, 0,2,3,  4,6,5, 4,7,6,
        0,4,5, 0,5,1,  1,5,6, 1,6,2,
        2,6,7, 2,7,3,  3,7,4, 3,4,0
    };
    CUdeviceptr vptr = (CUdeviceptr)(uintptr_t)verts;
    OptixBuildInput bi;
    memset(&bi, 0, sizeof bi);
    bi.type = (OptixBuildInputType)0x2141u;
    OptixBuildInputTriangleArray* ta = &bi.triangleArray;
    ta->vertexBuffers = &vptr;
    ta->numVertices = 8;
    ta->vertexFormat = (OptixVertexFormat)0x2121;
    ta->indexBuffer = (CUdeviceptr)(uintptr_t)idx;
    ta->numIndexTriplets = 12;
    ta->indexFormat = (OptixIndicesFormat)0x2103;
    ta->numSbtRecords = 1;

    void* rec = NULL;
    if (!ghost_backend_s_accel_build(&bi, 1, 0x53454c46ULL, &rec)) return 0;

    float image[16 * 16 * 4];
    GhostSoftLaunchParams p;
    memset(&p, 0, sizeof p);
    p.magic = GHOST_SOFT_LAUNCH_MAGIC;
    p.version = GHOST_SOFT_LAUNCH_VERSION;
    p.width = 16; p.height = 16; p.samples = 1;
    p.flags = GHOST_SOFT_FLAG_SHADOWS;
    p.traversable = 0x53454c46ULL;
    p.colorBuffer = (unsigned long long)(uintptr_t)image;
    p.camPos[0] = 0.0f; p.camPos[1] = 0.0f; p.camPos[2] = 4.0f;
    p.camFwd[2] = -1.0f;
    p.camRight[0] = 1.0f;
    p.camUp[1] = 1.0f;
    p.fovYDeg = 45.0f;
    p.exposure = 1.0f;

    if (!ghost_backend_s_launch((unsigned long long)(uintptr_t)&p, sizeof p, 16, 16, 1)) return 0;
    int centre = (8 * 16 + 8) * 4;
    return image[centre] > 0.02f || image[centre + 1] > 0.02f || image[centre + 2] > 0.02f;
}

#endif /* GHOST_OPTIX_BACKEND_S_H */
