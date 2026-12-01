# Intentional copyright-scanner positive fixture

This directory contains licensed third-party source for testing the staging
copyright bot. It is separate from the JDK source and test trees and is not
integrated into the JDK build.

## Source and license

- Project: [LZ4](https://github.com/lz4/lz4), version `v1.10.0`.
- Upstream commit: `ebb370ca83af193212df4dcbadcc5d87bc0de2f0`.
- [`lz4.c`](https://github.com/lz4/lz4/blob/ebb370ca83af193212df4dcbadcc5d87bc0de2f0/lib/lz4.c)
  is an unmodified copy of upstream `lib/lz4.c`.
- [`LICENSE`](https://github.com/lz4/lz4/blob/ebb370ca83af193212df4dcbadcc5d87bc0de2f0/lib/LICENSE)
  is an unmodified copy of the upstream library license.
- Source SHA-256: `9396f7de527bc8435de9c7569fb7998e56545a84b4f3c2d808c0235c01774539`.

The source is licensed under BSD-2-Clause. Its original copyright notice,
license conditions, and disclaimer are preserved in `lz4.c`; the accompanying
`LICENSE` is also retained. Keep those notices with any redistribution and do
not replace them with a JDK copyright header. Binary redistribution, if ever
introduced, must also retain the notices as required by the license.

## Expected scanner behavior

Adding the complete `lz4.c` file is intended to produce a positive scan result.
The candidate was verified on December 1, 2026 using FossID Toolbox 1.7.15 and
the staging bot's version-1 policy: minimum match size 128, trusted project
`openjdk/jdk`, and ignored project expression `(?i)openjdk/(?!jdk$).*` with any
reported version and matched file path. It produced 196 reviewable matches,
including matches to `lz4/lz4` version 1.10.0.

The positive is an intentional third-party match, introduced under the source's
redistribution license. It exercises detection and review while preserving the upstream license terms. Match counts can change as the FossID database changes.

The staging bot watches this repository's `testSKARA` branch. It will see the
fixture after a commit containing these files is pushed to that branch.
