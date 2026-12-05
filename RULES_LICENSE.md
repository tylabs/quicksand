# QuickSand YARA Signature Licensing

QuickSand separates licensing between the **analysis engine** and the **YARA detection signatures**:

- **QuickSand Engine (`src/quicksand/quicksand.py` and CLI):** Licensed under the [MIT License](LICENSE).
- **Community YARA Signatures (`src/quicksand/quicksand_*.yara`):** Licensed under the **Detection Rule License (DRL) 1.1** below.
- **QuickSand Pro YARA Signatures (`malwaretracker.com` Commercial Feed & `quicksand-rules-pro`):** Licensed under the **QuickSand Commercial Subscription License** below.

---

## 1. Community YARA Signatures — Detection Rule License (DRL) 1.1

Copyright (c) 2015–2026 Tyler McLellan / tylabs.com / malwaretracker.com

The community YARA signatures distributed in `src/quicksand/quicksand_exploits.yara`, `src/quicksand/quicksand_exe.yara`, and `src/quicksand/quicksand_pdf.yara` are licensed under the **Detection Rule License (DRL) 1.1**:

1. **Grant of Rights:** You are granted a worldwide, royalty-free, non-exclusive license to use, copy, modify, convert, and distribute the Community Detection Rules, in original or modified form, for defensive security operations, threat research, and integration into open-source or commercial security products.
2. **Attribution & Notices:** Any redistribution or conversion of the Community Detection Rules (or substantial portions thereof) must retain the original author attribution (`@tylabs` / `tylabs.com` / `malwaretracker.com`), copyright notices, and a reference to this license (DRL 1.1).
3. **Rule References:** Where a rule includes a reference or identifier linking back to QuickSand / malwaretracker.com, that attribution must remain intact.
4. **No Endorsement:** Neither the name of tylabs.com, QuickSand, nor malwaretracker.com may be used to endorse or promote derived products without prior written permission.
5. **No Warranty:** THE DETECTION RULES ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, OR ABSENCE OF FALSE POSITIVES OR FALSE NEGATIVES.

Full DRL 1.1 specification reference: <https://github.com/SigmaHQ/Detection-Rule-License>

---

## 2. QuickSand Pro YARA Signatures — Commercial Subscription License

Copyright (c) 2026 tylabs.com / malwaretracker.com. All rights reserved.

Pro YARA signatures delivered via the authenticated `malwaretracker.com` signature feed (including `quicksand --update` with a paid API key, private `quicksand-rules-pro` Python wheels, or enterprise rule mirrors) are **proprietary commercial signatures** subject to the following terms:

1. **Authorized Use:** Active paid subscribers are granted a non-exclusive, non-transferable, revocable license to deploy and execute the Pro signatures strictly within their own organization's internal security infrastructure, pipelines, and incident response workflows.
2. **Prohibited Redistribution:** Subscribers may **not** redistribute, resell, publish, mirror publicly, upload to public repositories/sandboxes, or share Pro signatures (or API credentials) outside their licensed organization.
3. **Watermarking & Audit:** Pro signature downloads may include non-functional, customer-specific license identifiers for leak attribution and subscription enforcement.
4. **Termination:** Upon subscription cancellation, non-renewal, or revocation for license violation, access to the Pro feed terminates immediately and cached Pro signature files must be deleted (subscribers may revert to the DRL 1.1 Community signatures bundled with QuickSand).
5. **Embargo Graduation:** At tylabs.com's discretion, Pro signatures may automatically graduate into the open-source Community signatures after an embargo period (typically 60 days from publication). Once officially published in the public `tylabs/quicksand` repository, those graduated rules are governed by DRL 1.1.
