# Third-party components

## lwIP

The Git submodule `third_party/lwip` is pinned to lwIP 2.2.1,
`STABLE-2_2_1_RELEASE`, commit `77dcd25a72509eb83f72b033d219b1d40cd8eb95`.
Upstream: https://github.com/lwip-tcpip/lwip

The build generates private copies of `ip4.c`, `ip6.c`, `tcp_in.c` and `udp.c` with five
transparent-proxy adaptations. The upstream submodule is not modified.
Keep the individual source-file copyright headers as well as the following
BSD-style distribution notice when redistributing binaries:

```
Copyright (c) 2001, 2002 Swedish Institute of Computer Science.
All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.
3. The name of the author may not be used to endorse or promote products
   derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT
SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY
OF SUCH DAMAGE.
```

## Wintun

Upstream: https://www.wintun.net/ and https://github.com/WireGuard/wintun

`api/wintun.h` was present in the working directory. Its SPDX license is
`GPL-2.0 OR MIT`, copyright (c) 2018-2021 WireGuard LLC. All Rights Reserved.
The application directly imports the user's `wintun.dll` through an MSVC import
library generated from `api/wintun.def`; the DLL is not committed or fetched by
this project. The adapter ownership fix is implemented by
[patches/wintun-ownership.patch](patches/wintun-ownership.patch) against upstream
commit `ec0a6b98456fe1ba52567bb2add4bbf5f64315a1`. The patched API C sources and
the offline policy test harness are GPL-2.0; preserve the upstream copyright
headers and provide the corresponding source and GPLv2 license when distributing
the modified DLL. This is a modified API build, not an official Wintun release.
The API-only helper preserves the supplied embedded driver package unchanged;
the explicit signed-build helper rebuilds and signs the driver and catalogue.
The patched API upgrades older driver versions in place without deleting other
clients' devices; the exported Wintun interface remains unchanged.
Retain the corresponding driver distribution license. Do not represent the
modified DLL as an official Wintun-signed binary.
