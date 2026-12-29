# Descriptions from others

`backend/sil_explorer/products.py` holds one-line product descriptions from these open lists. Their licences follow in full.

## endoflife.date (github.com/endoflife-date/endoflife.date)

Copyright 2020 endoflife.date contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## Homebrew (github.com/Homebrew/homebrew-core and homebrew-cask)

BSD 2-Clause License

Copyright (c) 2009-present, Homebrew contributors
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice,
  this list of conditions and the following disclaimer in the documentation
  and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

homebrew-cask: Copyright (c) 2013-present, Homebrew contributors, under the same licence.

## Canonical Ubuntu Vulnerability Data

[Ubuntu Security Notices](https://github.com/canonical/ubuntu-security-notices), published by Canonical, licensed [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The fallback captures the source JSON unchanged and projects only structured version-range and score fields for comparison. Source attribution, original location and licence are labelled in the result and reports. Those data excerpts/projections are offered under the same CC BY-SA 4.0 terms; the integration code is separate. A missing or withdrawn entry is not evidence that a package is safe.

## Scanner data, public checks and detection rules

- [anchore/nvd-data-overrides](https://github.com/anchore/nvd-data-overrides), CC0 1.0. One JSON file is captured for a record whose version list changed. Its version ranges and the date of the CVE record it was built from are shown.
- [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates), MIT. Only the dates of the versions of one file are read, through GitHub's list of commits. The template is not fetched.
- Pull requests of [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma), [elastic/detection-rules](https://github.com/elastic/detection-rules), [splunk/security_content](https://github.com/splunk/security_content) and [Azure/Azure-Sentinel](https://github.com/Azure/Azure-Sentinel). GitHub's answer to one search is captured. Number, day and state are shown. No rule is fetched.

## CWE list

`sil_explorer/weaknesses.py` holds the names and technical impacts of the [CWE list](https://cwe.mitre.org), version 4.15 of 16 July 2024, taken from the copy of the XML in the npm package cwe-sdk 1.1.19. Copyright (c) 2006-2024, The MITRE Corporation. CWE and the CWE logo are trademarks of The MITRE Corporation.

CWE Usage: MITRE hereby grants you a non-exclusive, royalty-free license to use
CWE for research, development, and commercial purposes. Any copy you make for
such purposes is authorized on the condition that you reproduce MITRE’s
copyright designation and this license in any such copy.

DISCLAIMERS

ALL DOCUMENTS AND THE INFORMATION CONTAINED IN THE CWE ARE PROVIDED ON AN
"AS IS" BASIS AND THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS
SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS,
AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING
BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION THEREIN WILL NOT
INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR
A PARTICULAR PURPOSE AND NONINFRINGEMENT.

IN NO EVENT SHALL THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS
SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS,
AGENTS, AND EMPLOYEES BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE INFORMATION OR THE USE OR OTHER DEALINGS IN THE CWE.
