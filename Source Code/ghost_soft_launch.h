// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Christopher Maniut (Void-Compute)

/*
   ghost_soft_launch.h — launch-parameter protocol for Ghost Backend S
   (CPU software ray tracing).

   Backend S is a host-side OptiX backend: it consumes the same host ABI as
   every other Ghost OptiX backend (module / program group / pipeline /
   acceleration structure / SBT / optixLaunch), but the ray generation and
   shading work is performed on the CPU instead of executing app PTX on a GPU.

   App PTX is *not* interpreted. Instead, a renderer that wants the software
   fallback places a GhostSoftLaunchParams block at the start of its launch
   parameters. Backend S reads that block, ray-traces the acceleration
   structures it built earlier, and writes RGBA float pixels back through
   colorBuffer. Geometry still comes from the real OptixBuildInput arrays, so
   the same BLAS used by Backend H/V drives the software path.

   This header is intentionally dependency-free (plain C types) so it can be
   shared by the DLL, tests and any renderer that wants a guaranteed
   no-GPU path.
*/
#ifndef GHOST_SOFT_LAUNCH_H
#define GHOST_SOFT_LAUNCH_H

#define GHOST_SOFT_LAUNCH_MAGIC    0x54525347u  /* memory bytes 'G','S','R','T' */
#define GHOST_SOFT_LAUNCH_VERSION  1u

/* GhostSoftLaunchParams::flags */
#define GHOST_SOFT_FLAG_SHADOWS   0x00000001u   /* trace a shadow ray per hit */
#define GHOST_SOFT_FLAG_DEPTH     0x00000002u   /* also write depthBuffer if set */

typedef struct GhostSoftLaunchParams
{
    unsigned int  magic;          /* GHOST_SOFT_LAUNCH_MAGIC */
    unsigned int  version;        /* GHOST_SOFT_LAUNCH_VERSION */
    unsigned int  width;          /* image width  (0 -> launch width) */
    unsigned int  height;         /* image height (0 -> launch height) */
    unsigned int  samples;        /* samples per pixel, 1..8 (0 -> 1) */
    unsigned int  flags;          /* GHOST_SOFT_FLAG_* */

    unsigned long long traversable;   /* OptixTraversableHandle from optixAccelBuild */
    unsigned long long colorBuffer;   /* CUdeviceptr: float4 RGBA, row-major */
    unsigned long long depthBuffer;   /* CUdeviceptr: float, row-major (optional) */

    /* Camera basis. camFwd/right/up need not be unit length; Backend S
       normalises them. Defaults are used when camFwd is zero. */
    float camPos[3];   float pad0;
    float camFwd[3];   float pad1;
    float camRight[3]; float pad2;
    float camUp[3];    float pad3;

    float fovYDeg;     /* vertical field of view, degrees (0 -> 45) */
    float exposure;    /* linear exposure before gamma (0 -> 1) */

    float skyTop[3];    /* sky gradient at +Y */
    float skyBottom[3]; /* sky gradient at -Y */

    float lightDir[3];  float pad4;   /* direction *towards* the light */
    float lightColor[3]; float pad5;  /* linear light colour */
    float ambient;      /* ambient fraction, 0..1 (0 -> 0.18) */

    /* Optional ground plane. This is a *shading* feature, not geometry: the
       plane is not part of the acceleration structure, so it never shifts
       primitive indices. When enabled, Backend S intersects the primary ray
       with y = groundY and shades the hit with a neutral material that
       receives cast shadows from the real geometry. */
    unsigned int groundEnabled;   /* 0 -> no ground plane */
    unsigned int groundChecker;   /* 1 -> checkerboard, 0 -> flat */
    float groundY;                /* plane height in world units */
    float groundScale;            /* checker cell size (0 -> 1) */
    float groundColor[3];         /* base albedo */
    unsigned int reserved[1];
} GhostSoftLaunchParams;

#endif /* GHOST_SOFT_LAUNCH_H */
