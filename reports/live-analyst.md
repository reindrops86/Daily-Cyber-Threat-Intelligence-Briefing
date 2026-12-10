# Analyst Briefing - 2026-12-10

**Generated:** 2026-12-10

> LIVE DATA: vulnerability existence, exploitation status, and severity are sourced from the public CISA KEV catalog and the NVD API. Sector relevance and environment reachability are self-declared by the analyst in config/watchlist.json and are not independently verified -- edit that file to match your real environment before relying on this report. Infrastructure clusters, direct KEV exposure observations, and provider enrichment context may be supplied through data/manual_signals.json by Threat-Ingest. Imported provider context is evidence for analyst review, not an independent verdict of maliciousness. Actor-campaign and dark-web findings are unavailable unless supplied by an analyst.

_Score = base (rule severity) x amplifier_factor (extra corroborating signal types) x source_confidence (independent sources, capped so circular reporting cannot inflate it) x signal_confidence (mean collector confidence) x asset_multiplier (data sensitivity, exposure, and operational importance of the affected asset), capped at 100. Severity is a fixed band on that score, never hand-set._

_Confidence bands: >=0.85 high (multiple reliable sources or direct telemetry), 0.60-0.84 moderate (single reliable source or partial corroboration), <0.60 low (single low-reliability source, e.g. an unconfirmed dark-web post)._

_Evidence labels: Reported fact = published by an authoritative source (CISA KEV, NVD, vendor advisory); Observed telemetry = seen directly in the organization's own tooling; Third-party report = a feed, sharing group, or monitoring service's claim, not verified here; Automated inference = produced by correlation or provider enrichment (Threat-Ingest clusters, exposure matches, provider context) and requires analyst review; Analyst assessment = a judgment declared by the analyst (config/watchlist.json, manual entries), not independently verified._

## Vulnerability Patch Priority (KEV + EPSS + CVSS)

_Patch priority combines three independent signals and is shown alongside, not folded into, the finding score: P1 = listed in CISA KEV (exploitation confirmed); P2 = not in KEV but EPSS >= 0.10 or CVSS >= 9.0; P3 = neither. EPSS is FIRST.org's modelled probability of exploitation in the next 30 days; CVSS is the NVD base severity. A missing value is reported as 'n/a', never guessed._

| CVE | Priority | In KEV | EPSS (percentile) | CVSS | Finding |
|---|---|---|---|---|---|
| CVE-2025-25249 | P1 - patch now | yes | 0.037 (90%) | 8.1 | CTI-001:CVE-2025-25249 |
| CVE-2025-61624 | P1 - patch now | yes | 0.013 (72%) | 6.0 | CTI-001:CVE-2025-61624 |
| CVE-2026-104935 | P1 - patch now | yes | 0.931 (100%) | 8.6 | CTI-001:CVE-2026-104935 |
| CVE-2026-111357 | P1 - patch now | yes | 0.010 (64%) | 7.0 | CTI-001:CVE-2026-111357 |
| CVE-2026-118527 | P1 - patch now | yes | 0.078 (95%) | 4.3 | CTI-001:CVE-2026-118527 |
| CVE-2026-145693 | P1 - patch now | yes | 0.031 (88%) | 9.3 | CTI-001:CVE-2026-145693 |
| CVE-2026-19490 | P1 - patch now | yes | 0.742 (100%) | 9.3 | CTI-001:CVE-2026-19490 |
| CVE-2026-8452 | P1 - patch now | yes | 0.036 (90%) | 8.8 | CTI-001:CVE-2026-8452 |
| CVE-2026-88771 | P1 - patch now | yes | 0.791 (100%) | 9.5 | CTI-001:CVE-2026-88771 |
| CVE-2026-88772 | P1 - patch now | yes | 0.766 (100%) | 9.5 | CTI-001:CVE-2026-88772 |
| CVE-2026-88779 | P1 - patch now | yes | 0.114 (96%) | n/a | CTI-001:CVE-2026-88779 |
| CVE-2026-104935 | P2 - patch this cycle | no | 0.931 (100%) | 8.6 | CTI-005:CVE-2026-104935 |
| CVE-2026-88779 | P2 - patch this cycle | no | 0.114 (96%) | 7.5 | CTI-005:CVE-2026-88779 |

## CTI-001:CVE-2025-25249 - Exploited vulnerability reachable in the environment and targeting our sector: CVE-2025-25249
**Severity:** high | **Score:** 50.59 | **State:** PENDING_VERIFICATION _Score and severity reflect the last active measurement on 2026-10-09, not current risk; state is PENDING_VERIFICATION._
**What changed:** No supporting evidence today (62 day(s) since last observed); not yet treated as reduced risk.
**Why reported today:** deadline passed
**Independent sources:** 3
**Addresses:** PIR-001
**Patch priority:** P1 - patch now (listed in CISA KEV, exploitation confirmed)
**Evidence:**
- **Reported fact:** [cisa_kev, reliability A, confidence 0.99, supports] CISA KEV catalog: Fortinet Multiple Products - Fortinet FortiOS, FortiSwitchManager, and FortiSASE contain a heap-based buffer overflow vulnerability that allows an attacker to execute unauthorized code or commands via specially crafted packets. (added 2026-09-09, remediation due 2026-09-12). (first seen 2026-09-09, last seen 2026-10-09; source date 2026-09-09; collected 2026-10-09T17:29:04+00:00; [original source](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json))
- **Analyst assessment:** [user_watchlist_config, reliability B, confidence 0.60, supports] Declared reachable per config/watchlist.json (matched 'fortios'). Edit that file to reflect your real environment. (first seen 2026-09-10, last seen 2026-10-09; source date 2026-09-10; collected 2026-10-09)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Organization sector declared as 'EDIT ME: e.g. financial services, healthcare, manufacturing' in config/watchlist.json; this is a self-declared business fact, not independently corroborated. (first seen 2026-09-10, last seen 2026-09-10; source date 2026-09-10)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Organization sector declared as 'airlines and healthcare (research interest, not an operated environment)' in config/watchlist.json; this is a self-declared business fact, not independently corroborated. (first seen 2026-09-11, last seen 2026-09-11; source date 2026-09-11; collected 2026-09-11)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Sector relevance for 'fortios' declared as 'airlines and healthcare' in config/watchlist.json; this is a self-declared judgment, not independently corroborated. (first seen 2026-09-11, last seen 2026-10-09; source date 2026-09-11; collected 2026-10-09)
**Score components:** {'base': 70.0, 'amplifier_factor': 1.0, 'source_confidence': 1.1, 'signal_confidence': 0.73, 'asset_multiplier': 0.9}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-09-17 | **Recommended action:** Patch or virtually patch within the SLA window; confirm compensating controls until then.
**Verification method:** Re-scan the asset and confirm the vulnerability signature is no longer detected.

## CTI-001:CVE-2025-61624 - Exploited vulnerability reachable in the environment and targeting our sector: CVE-2025-61624
**Severity:** high | **Score:** 50.59 | **State:** PENDING_VERIFICATION _Score and severity reflect the last active measurement on 2026-11-15, not current risk; state is PENDING_VERIFICATION._
**What changed:** No supporting evidence today (25 day(s) since last observed); not yet treated as reduced risk.
**Why reported today:** deadline passed
**Independent sources:** 3
**Addresses:** PIR-001
**Patch priority:** P1 - patch now (listed in CISA KEV, exploitation confirmed)
**Evidence:**
- **Reported fact:** [cisa_kev, reliability A, confidence 0.99, supports] CISA KEV catalog: Fortinet Multiple Products - FortiOS, FortiPAM, FortiProxy, and FortiSwitchManager contain a path traversal vulnerability that may allow an authenticated attacker with admin profile and at least read-write permissions to write or delete arbitrary files via specific CLI commands. (added 2026-10-16, remediation due 2026-10-19). (first seen 2026-10-16, last seen 2026-11-15; source date 2026-10-16; collected 2026-11-15T11:31:18+00:00; [original source](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json))
- **Analyst assessment:** [user_watchlist_config, reliability B, confidence 0.60, supports] Declared reachable per config/watchlist.json (matched 'fortios'). Edit that file to reflect your real environment. (first seen 2026-10-17, last seen 2026-11-15; source date 2026-10-17; collected 2026-11-15)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Sector relevance for 'fortios' declared as 'airlines and healthcare' in config/watchlist.json; this is a self-declared judgment, not independently corroborated. (first seen 2026-10-17, last seen 2026-11-15; source date 2026-10-17; collected 2026-11-15)
**Score components:** {'base': 70.0, 'amplifier_factor': 1.0, 'source_confidence': 1.1, 'signal_confidence': 0.73, 'asset_multiplier': 0.9}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Patch or virtually patch within the SLA window; confirm compensating controls until then.
**Verification method:** Re-scan the asset and confirm the vulnerability signature is no longer detected.

## CTI-001:CVE-2026-104935 - Exploited vulnerability reachable in the environment and targeting our sector: CVE-2026-104935
**Severity:** high | **Score:** 50.59 | **State:** PENDING_VERIFICATION _Score and severity reflect the last active measurement on 2026-11-12, not current risk; state is PENDING_VERIFICATION._
**What changed:** No supporting evidence today (28 day(s) since last observed); not yet treated as reduced risk.
**Why reported today:** deadline passed
**Independent sources:** 3
**Addresses:** PIR-001
**Patch priority:** P1 - patch now (listed in CISA KEV, exploitation confirmed)
**Evidence:**
- **Reported fact:** [cisa_kev, reliability A, confidence 0.99, supports] CISA KEV catalog: Ivanti Connect Secure - Ivanti Connect Secure contains an authentication bypass by spoofing vulnerability that allows a remote unauthenticated attacker to execute arbitrary commands. (added 2026-10-13, remediation due 2026-10-16). (first seen 2026-10-13, last seen 2026-11-12; source date 2026-10-13; collected 2026-11-12T11:31:31+00:00; [original source](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json))
- **Analyst assessment:** [user_watchlist_config, reliability B, confidence 0.60, supports] Declared reachable per config/watchlist.json (matched 'ivanti connect secure'). Edit that file to reflect your real environment. (first seen 2026-10-13, last seen 2026-11-12; source date 2026-10-13; collected 2026-11-12)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Sector relevance for 'ivanti connect secure' declared as 'airlines and healthcare' in config/watchlist.json; this is a self-declared judgment, not independently corroborated. (first seen 2026-10-13, last seen 2026-11-12; source date 2026-10-13; collected 2026-11-12)
**Score components:** {'base': 70.0, 'amplifier_factor': 1.0, 'source_confidence': 1.1, 'signal_confidence': 0.73, 'asset_multiplier': 0.9}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-20 | **Recommended action:** Patch or virtually patch within the SLA window; confirm compensating controls until then.
**Verification method:** Re-scan the asset and confirm the vulnerability signature is no longer detected.

## CTI-001:CVE-2026-111357 - Exploited vulnerability reachable in the environment and targeting our sector: CVE-2026-111357
**Severity:** high | **Score:** 50.59 | **State:** PENDING_VERIFICATION _Score and severity reflect the last active measurement on 2026-11-29, not current risk; state is PENDING_VERIFICATION._
**What changed:** No supporting evidence today (11 day(s) since last observed); not yet treated as reduced risk.
**Why reported today:** deadline passed
**Independent sources:** 3
**Addresses:** PIR-001
**Patch priority:** P1 - patch now (listed in CISA KEV, exploitation confirmed)
**Evidence:**
- **Reported fact:** [cisa_kev, reliability A, confidence 0.99, supports] CISA KEV catalog: Ivanti Connect Secure - Ivanti Connect Secure contains a missing authentication for critical function vulnerability that could allow a local authenticated attacker to escalate their privileges. This vulnerability can be chained with CVE-2026-104935 and CVE-2026-118527. (added 2026-10-30, remediation due 2026-11-02). (first seen 2026-10-30, last seen 2026-11-29; source date 2026-10-30; collected 2026-11-29T11:31:23+00:00; [original source](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json))
- **Analyst assessment:** [user_watchlist_config, reliability B, confidence 0.60, supports] Declared reachable per config/watchlist.json (matched 'ivanti connect secure'). Edit that file to reflect your real environment. (first seen 2026-10-31, last seen 2026-11-29; source date 2026-10-31; collected 2026-11-29)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Sector relevance for 'ivanti connect secure' declared as 'airlines and healthcare' in config/watchlist.json; this is a self-declared judgment, not independently corroborated. (first seen 2026-10-31, last seen 2026-11-29; source date 2026-10-31; collected 2026-11-29)
**Score components:** {'base': 70.0, 'amplifier_factor': 1.0, 'source_confidence': 1.1, 'signal_confidence': 0.73, 'asset_multiplier': 0.9}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-11-07 | **Recommended action:** Patch or virtually patch within the SLA window; confirm compensating controls until then.
**Verification method:** Re-scan the asset and confirm the vulnerability signature is no longer detected.

## CTI-001:CVE-2026-118527 - Exploited vulnerability reachable in the environment and targeting our sector: CVE-2026-118527
**Severity:** high | **Score:** 50.59 | **State:** PENDING_VERIFICATION _Score and severity reflect the last active measurement on 2026-11-29, not current risk; state is PENDING_VERIFICATION._
**What changed:** No supporting evidence today (11 day(s) since last observed); not yet treated as reduced risk.
**Why reported today:** deadline passed
**Independent sources:** 3
**Addresses:** PIR-001
**Patch priority:** P1 - patch now (listed in CISA KEV, exploitation confirmed)
**Evidence:**
- **Reported fact:** [cisa_kev, reliability A, confidence 0.99, supports] CISA KEV catalog: Ivanti Connect Secure - Ivanti Connect Secure contains a generation of predictable numbers or identifiers vulnerability that allows a remote authenticated attacker to upload files with attacker-controlled content to a known location on disk. This vulnerability can be chained with CVE-2026-104935 and CVE-2026-111357. (added 2026-10-30, remediation due 2026-11-13). (first seen 2026-10-30, last seen 2026-11-29; source date 2026-10-30; collected 2026-11-29T11:31:23+00:00; [original source](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json))
- **Analyst assessment:** [user_watchlist_config, reliability B, confidence 0.60, supports] Declared reachable per config/watchlist.json (matched 'ivanti connect secure'). Edit that file to reflect your real environment. (first seen 2026-10-31, last seen 2026-11-29; source date 2026-10-31; collected 2026-11-29)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Sector relevance for 'ivanti connect secure' declared as 'airlines and healthcare' in config/watchlist.json; this is a self-declared judgment, not independently corroborated. (first seen 2026-10-31, last seen 2026-11-29; source date 2026-10-31; collected 2026-11-29)
**Score components:** {'base': 70.0, 'amplifier_factor': 1.0, 'source_confidence': 1.1, 'signal_confidence': 0.73, 'asset_multiplier': 0.9}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-11-07 | **Recommended action:** Patch or virtually patch within the SLA window; confirm compensating controls until then.
**Verification method:** Re-scan the asset and confirm the vulnerability signature is no longer detected.

## CTI-001:CVE-2026-145693 - Exploited vulnerability reachable in the environment and targeting our sector: CVE-2026-145693
**Severity:** high | **Score:** 50.59 | **State:** UNCHANGED
**What changed:** No material change since the previous briefing.
**Why reported today:** severity requires continued visibility
**Independent sources:** 3
**Addresses:** PIR-001
**Patch priority:** P1 - patch now (listed in CISA KEV, exploitation confirmed)
**Evidence:**
- **Reported fact:** [cisa_kev, reliability A, confidence 0.99, supports] CISA KEV catalog: Microsoft Exchange Server - Microsoft Exchange Server contains an improper neutralization of input during web page generation vulnerability in Outlook on the web. An unauthenticated attacker can send a specially crafted email that, when viewed by a user in OWA, can execute attacker-controlled script in the user's session, allowing the attacker to read or send mail as that user. (added 2026-12-07, remediation due 2026-12-10). (first seen 2026-12-07, last seen 2026-12-10; source date 2026-12-07; collected 2026-12-10T11:33:05+00:00; [original source](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json))
- **Analyst assessment:** [user_watchlist_config, reliability B, confidence 0.60, supports] Declared reachable per config/watchlist.json (matched 'microsoft exchange server'). Edit that file to reflect your real environment. (first seen 2026-12-08, last seen 2026-12-10; source date 2026-12-08; collected 2026-12-10)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Sector relevance for 'microsoft exchange server' declared as 'airlines and healthcare' in config/watchlist.json; this is a self-declared judgment, not independently corroborated. (first seen 2026-12-08, last seen 2026-12-10; source date 2026-12-08; collected 2026-12-10)
**Score components:** {'base': 70.0, 'amplifier_factor': 1.0, 'source_confidence': 1.1, 'signal_confidence': 0.73, 'asset_multiplier': 0.9}
**Owner:** research | **Deadline:** 2026-12-15 | **Recommended action:** Patch or virtually patch within the SLA window; confirm compensating controls until then.
**Verification method:** Re-scan the asset and confirm the vulnerability signature is no longer detected.

## CTI-001:CVE-2026-19490 - Exploited vulnerability reachable in the environment and targeting our sector: CVE-2026-19490
**Severity:** high | **Score:** 50.59 | **State:** PENDING_VERIFICATION _Score and severity reflect the last active measurement on 2026-10-09, not current risk; state is PENDING_VERIFICATION._
**What changed:** No supporting evidence today (62 day(s) since last observed); not yet treated as reduced risk.
**Why reported today:** deadline passed
**Independent sources:** 3
**Addresses:** PIR-001
**Patch priority:** P1 - patch now (listed in CISA KEV, exploitation confirmed)
**Evidence:**
- **Reported fact:** [cisa_kev, reliability A, confidence 0.99, supports] CISA KEV catalog: Citrix NetScaler - Citrix NetScaler ADC and NetScaler Gateway contain an authentication-bypass vulnerability involving an alternate path or channel. When the NetScaler appliance is configured as an AAA virtual server or as a Gateway (SSL VPN, ICA Proxy, CVPN, or RDP Proxy), an unauthenticated remote threat actor may be able to bypass authentication. (added 2026-09-09, remediation due 2026-09-12). (first seen 2026-09-09, last seen 2026-10-09; source date 2026-09-09; collected 2026-10-09T17:29:04+00:00; [original source](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json))
- **Analyst assessment:** [user_watchlist_config, reliability B, confidence 0.60, supports] Declared reachable per config/watchlist.json (matched 'citrix netscaler'). Edit that file to reflect your real environment. (first seen 2026-09-11, last seen 2026-10-09; source date 2026-09-11; collected 2026-10-09)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Organization sector declared as 'airlines and healthcare (research interest, not an operated environment)' in config/watchlist.json; this is a self-declared business fact, not independently corroborated. (first seen 2026-09-11, last seen 2026-09-11; source date 2026-09-11; collected 2026-09-11)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Sector relevance for 'citrix netscaler' declared as 'airlines and healthcare' in config/watchlist.json; this is a self-declared judgment, not independently corroborated. (first seen 2026-09-11, last seen 2026-10-09; source date 2026-09-11; collected 2026-10-09)
**Score components:** {'base': 70.0, 'amplifier_factor': 1.0, 'source_confidence': 1.1, 'signal_confidence': 0.73, 'asset_multiplier': 0.9}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-09-18 | **Recommended action:** Patch or virtually patch within the SLA window; confirm compensating controls until then.
**Verification method:** Re-scan the asset and confirm the vulnerability signature is no longer detected.

## CTI-001:CVE-2026-8452 - Exploited vulnerability reachable in the environment and targeting our sector: CVE-2026-8452
**Severity:** high | **Score:** 50.59 | **State:** PENDING_VERIFICATION _Score and severity reflect the last active measurement on 2026-09-25, not current risk; state is PENDING_VERIFICATION._
**What changed:** No supporting evidence today (76 day(s) since last observed); not yet treated as reduced risk.
**Why reported today:** deadline passed
**Independent sources:** 3
**Addresses:** PIR-001
**Patch priority:** P1 - patch now (listed in CISA KEV, exploitation confirmed)
**Evidence:**
- **Reported fact:** [cisa_kev, reliability A, confidence 0.99, supports] CISA KEV catalog: Citrix NetScaler ADC and NetScaler Gateway - Citrix NetScaler ADC and NetScaler Gateway contain an improper restriction of operations within the bounds of a memory buffer vulnerability which could lead to denial of service.  (added 2026-08-26, remediation due 2026-08-29). (first seen 2026-08-26, last seen 2026-09-25; source date 2026-08-26; collected 2026-09-25T15:51:52+00:00; [original source](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json))
- **Analyst assessment:** [user_watchlist_config, reliability B, confidence 0.60, supports] Declared reachable per config/watchlist.json (matched 'citrix netscaler'). Edit that file to reflect your real environment. (first seen 2026-09-11, last seen 2026-09-25; source date 2026-09-11; collected 2026-09-25)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Organization sector declared as 'airlines and healthcare (research interest, not an operated environment)' in config/watchlist.json; this is a self-declared business fact, not independently corroborated. (first seen 2026-09-11, last seen 2026-09-11; source date 2026-09-11; collected 2026-09-11)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Sector relevance for 'citrix netscaler' declared as 'airlines and healthcare' in config/watchlist.json; this is a self-declared judgment, not independently corroborated. (first seen 2026-09-11, last seen 2026-09-25; source date 2026-09-11; collected 2026-09-25)
**Score components:** {'base': 70.0, 'amplifier_factor': 1.0, 'source_confidence': 1.1, 'signal_confidence': 0.73, 'asset_multiplier': 0.9}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-09-18 | **Recommended action:** Patch or virtually patch within the SLA window; confirm compensating controls until then.
**Verification method:** Re-scan the asset and confirm the vulnerability signature is no longer detected.

## CTI-001:CVE-2026-88771 - Exploited vulnerability reachable in the environment and targeting our sector: CVE-2026-88771
**Severity:** high | **Score:** 50.59 | **State:** PENDING_VERIFICATION _Score and severity reflect the last active measurement on 2026-10-27, not current risk; state is PENDING_VERIFICATION._
**What changed:** No supporting evidence today (44 day(s) since last observed); not yet treated as reduced risk.
**Why reported today:** deadline passed
**Independent sources:** 3
**Addresses:** PIR-001
**Patch priority:** P1 - patch now (listed in CISA KEV, exploitation confirmed)
**Evidence:**
- **Reported fact:** [cisa_kev, reliability A, confidence 0.99, supports] CISA KEV catalog: Citrix NetScaler - Citrix NetScaler ADC and NetScaler Gateway contain an improper input validation vulnerability that could allow an unauthenticated attacker to execute arbitrary commands. (added 2026-09-27, remediation due 2026-09-30). (first seen 2026-09-27, last seen 2026-10-27; source date 2026-09-27; collected 2026-10-27T16:44:51+00:00; [original source](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json))
- **Analyst assessment:** [user_watchlist_config, reliability B, confidence 0.60, supports] Declared reachable per config/watchlist.json (matched 'citrix netscaler'). Edit that file to reflect your real environment. (first seen 2026-09-29, last seen 2026-10-27; source date 2026-09-29; collected 2026-10-27)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Sector relevance for 'citrix netscaler' declared as 'airlines and healthcare' in config/watchlist.json; this is a self-declared judgment, not independently corroborated. (first seen 2026-09-29, last seen 2026-10-27; source date 2026-09-29; collected 2026-10-27)
**Score components:** {'base': 70.0, 'amplifier_factor': 1.0, 'source_confidence': 1.1, 'signal_confidence': 0.73, 'asset_multiplier': 0.9}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-06 | **Recommended action:** Patch or virtually patch within the SLA window; confirm compensating controls until then.
**Verification method:** Re-scan the asset and confirm the vulnerability signature is no longer detected.

## CTI-001:CVE-2026-88772 - Exploited vulnerability reachable in the environment and targeting our sector: CVE-2026-88772
**Severity:** high | **Score:** 50.59 | **State:** PENDING_VERIFICATION _Score and severity reflect the last active measurement on 2026-10-27, not current risk; state is PENDING_VERIFICATION._
**What changed:** No supporting evidence today (44 day(s) since last observed); not yet treated as reduced risk.
**Why reported today:** deadline passed
**Independent sources:** 3
**Addresses:** PIR-001
**Patch priority:** P1 - patch now (listed in CISA KEV, exploitation confirmed)
**Evidence:**
- **Reported fact:** [cisa_kev, reliability A, confidence 0.99, supports] CISA KEV catalog: Citrix NetScaler - Citrix NetScaler ADC and NetScaler Gateway contain an improper restriction of operations within the bounds of a memory buffer vulnerability that could allow for remote code execution or denial of service (added 2026-09-27, remediation due 2026-09-30). (first seen 2026-09-27, last seen 2026-10-27; source date 2026-09-27; collected 2026-10-27T16:44:51+00:00; [original source](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json))
- **Analyst assessment:** [user_watchlist_config, reliability B, confidence 0.60, supports] Declared reachable per config/watchlist.json (matched 'citrix netscaler'). Edit that file to reflect your real environment. (first seen 2026-09-29, last seen 2026-10-27; source date 2026-09-29; collected 2026-10-27)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Sector relevance for 'citrix netscaler' declared as 'airlines and healthcare' in config/watchlist.json; this is a self-declared judgment, not independently corroborated. (first seen 2026-09-29, last seen 2026-10-27; source date 2026-09-29; collected 2026-10-27)
**Score components:** {'base': 70.0, 'amplifier_factor': 1.0, 'source_confidence': 1.1, 'signal_confidence': 0.73, 'asset_multiplier': 0.9}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-06 | **Recommended action:** Patch or virtually patch within the SLA window; confirm compensating controls until then.
**Verification method:** Re-scan the asset and confirm the vulnerability signature is no longer detected.

## CTI-001:CVE-2026-88779 - Exploited vulnerability reachable in the environment and targeting our sector: CVE-2026-88779
**Severity:** high | **Score:** 50.59 | **State:** PENDING_VERIFICATION _Score and severity reflect the last active measurement on 2026-11-03, not current risk; state is PENDING_VERIFICATION._
**What changed:** No supporting evidence today (37 day(s) since last observed); not yet treated as reduced risk.
**Why reported today:** deadline passed
**Independent sources:** 3
**Addresses:** PIR-001
**Patch priority:** P1 - patch now (listed in CISA KEV, exploitation confirmed)
**Evidence:**
- **Reported fact:** [cisa_kev, reliability A, confidence 0.99, supports] CISA KEV catalog: Citrix NetScaler - Citrix NetScaler ADC (formerly Citrix ADC) and Citrix NetScaler Gateway (formerly Citrix Gateway) contain an improper restriction of operations within the bounds of a memory buffer vulnerability that could allow for a denial of service. (added 2026-10-04, remediation due 2026-10-07). (first seen 2026-10-04, last seen 2026-11-03; source date 2026-10-04; collected 2026-11-03T18:30:35+00:00; [original source](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json))
- **Analyst assessment:** [user_watchlist_config, reliability B, confidence 0.60, supports] Declared reachable per config/watchlist.json (matched 'citrix netscaler'). Edit that file to reflect your real environment. (first seen 2026-10-05, last seen 2026-11-03; source date 2026-10-05; collected 2026-11-03)
- **Analyst assessment:** [user_watchlist_config, reliability C, confidence 0.60, supports] Sector relevance for 'citrix netscaler' declared as 'airlines and healthcare' in config/watchlist.json; this is a self-declared judgment, not independently corroborated. (first seen 2026-10-05, last seen 2026-11-03; source date 2026-10-05; collected 2026-11-03)
**Score components:** {'base': 70.0, 'amplifier_factor': 1.0, 'source_confidence': 1.1, 'signal_confidence': 0.73, 'asset_multiplier': 0.9}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-12 | **Recommended action:** Patch or virtually patch within the SLA window; confirm compensating controls until then.
**Verification method:** Re-scan the asset and confirm the vulnerability signature is no longer detected.

## CTI-005:CVE-2026-104935 - Newly disclosed high-severity vulnerability reachable but not yet exploited: CVE-2026-104935
**Severity:** low | **Score:** 28.35 | **State:** PENDING_VERIFICATION _Score and severity reflect the last active measurement on 2026-10-15, not current risk; state is PENDING_VERIFICATION._
**What changed:** No supporting evidence today (56 day(s) since last observed); not yet treated as reduced risk.
**Why reported today:** deadline passed
**Independent sources:** 2
**Addresses:** PIR-002
**Patch priority:** P2 - patch this cycle (EPSS 0.931 >= 0.10)
**Evidence:**
- **Reported fact:** [nvd, reliability A, confidence 0.90, supports] NVD: CVE-2026-104935, CVSS 8.6. Authentication bypass by spoofing in ICS before version 25.1.3.0 allows a remote unauthenticated attacker to execute arbitrary commands. This does not impact ICS version 22.7R2.14 or prior. (first seen 2026-10-13, last seen 2026-10-15; source date 2026-10-13; collected 2026-10-15T15:39:36+00:00; [original source](https://nvd.nist.gov/vuln/detail/CVE-2026-104935))
- **Analyst assessment:** [user_watchlist_config, reliability B, confidence 0.60, supports] Declared reachable per config/watchlist.json (matched 'ivanti connect secure'). Edit that file to reflect your real environment. (first seen 2026-10-15, last seen 2026-10-15; source date 2026-10-15; collected 2026-10-15)
**Score components:** {'base': 40.0, 'amplifier_factor': 1.0, 'source_confidence': 1.05, 'signal_confidence': 0.75, 'asset_multiplier': 0.9}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-11-14 | **Recommended action:** Prioritize patching ahead of public exploitation; track KEV status daily.
**Verification method:** Re-scan the asset and confirm the vulnerability signature is no longer detected.

## CTI-005:CVE-2026-88779 - Newly disclosed high-severity vulnerability reachable but not yet exploited: CVE-2026-88779
**Severity:** low | **Score:** 28.35 | **State:** PENDING_VERIFICATION _Score and severity reflect the last active measurement on 2026-10-05, not current risk; state is PENDING_VERIFICATION._
**What changed:** No supporting evidence today (66 day(s) since last observed); not yet treated as reduced risk.
**Why reported today:** deadline passed
**Independent sources:** 2
**Addresses:** PIR-002
**Patch priority:** P2 - patch this cycle (EPSS 0.114 >= 0.10)
**Evidence:**
- **Reported fact:** [nvd, reliability A, confidence 0.90, supports] NVD: CVE-2026-88779, CVSS 7.5. Vulnerability in NetScaler ADC and NetScaler Gateway.

This issue affects ADC: before 14.1-73.41, before 13.1-64.28, before 14.1-73.41 FIPS, and before 13.1-37.282; Gateway: before 14.1-73.41 and befo (first seen 2026-10-04, last seen 2026-10-05; source date 2026-10-04; collected 2026-10-05T19:50:24+00:00; [original source](https://nvd.nist.gov/vuln/detail/CVE-2026-88779))
- **Analyst assessment:** [user_watchlist_config, reliability B, confidence 0.60, supports] Declared reachable per config/watchlist.json (matched 'citrix netscaler'). Edit that file to reflect your real environment. (first seen 2026-10-05, last seen 2026-10-05; source date 2026-10-05; collected 2026-10-05)
**Score components:** {'base': 40.0, 'amplifier_factor': 1.0, 'source_confidence': 1.05, 'signal_confidence': 0.75, 'asset_multiplier': 0.9}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-11-04 | **Recommended action:** Prioritize patching ahead of public exploitation; track KEV status daily.
**Verification method:** Re-scan the asset and confirm the vulnerability signature is no longer detected.

## CTI-004:TI-2026-0002 - Indicator corroborated by multiple independent sources: TI-2026-0002
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0002 (73 indicators: 0356cc5dbb826085c0de5ca038d5888bf29cd4c80b26da987a2b9dc2eee727be, 03745f11d65fcbea95ff01e32e31f0e0a687679deba39156be37ef977424d551, 089fadf8fcee6e35649065940f346777ac0f2067761259bde81b6710fc89d6b8, 0c0de3e0ddad3300bb1e3b17fe4ea48e3cfa7e5d0d313f355a6d25e230b796ff, 104.248.194.193:80, 159812997d29881c7ea02642914fe1efb997130477889e4fe3426f81434b5bad, 15f5980c718cda6c5b16ea81cd153ebef15f07a03378594a669395c0d51c64ed, 1707c849c17706537c7db56edf5f08aeb5e2cfa2d3e9c144a96d75a6dac09268, 1907be92bfb56439610fce9fa7be748c0e424b4c07ab1a163704a30d56b94f53, 206.189.104.97:80, 247a8bd16be5e5d8c26d4e0ba3697ad4abdf523e4424a8105b9688f98bfd4497, 33cb2391cc0a21681eb67b1b85ce43117641059494c249030be388fa178bbda2, 4043c95c58dfa8dedb4f485ea59f849b150d5882f4be8ba36cb98ff9dd67fc4e, 434baa345fb6291b150f5c8d577993c53b2eb18b8987af84142f7fe7e426f973, 4701f196c74af42b5ced01592bf4a74d54437b1c63b8aabfe1f92e9beabec769, 52d2fcbdd59d0beae12c03c5ae13adeffc39f50cec436d6071890a3c1b971d5e, 57fc974927b70736976b88fd369e7547892d8f227e7aa1a322e5b61aa562a93a, 5b66b317f4190b7d5835ee78b02c207ac6ade782564267f75a39cb2cbf46ed9f, 5b7487d9528a49f6b83d41c772529b4d02d08a363c4501a60a3c8f9a3eeb53fa, 5cc27b17795bd0cb766249d43e4082c5b900ef9d1184877cfa9c048533c945e0, 5d73b00bd37e96853bcb1f2cba845ce806b3c0dd8b83be3aaa58d0f42a235152, 5ec78072bdc620125502b8361c19cb3529a6d5b382da40197d2e7c103537fd47, 5f2f8bcba674f06398d2916abceb7e828aa0eb7ae74b2cb26bb0b4d58a14f85c, 665c09db96aa8704a4bfc44d4c4c3e6705c22f074c4c36ac32839e9006dddd30, 6d85af515457833a879ce9442a4b538b57558e10676c57a098db083722c889e3, 6e2c9918a3eee4233cb3058385011fb7c79bf2f801655ff7711174196f1dcb59, 6fa9d4e59f3555278ff55dd617356a51ecb43239abafa333c8fa82da2a1c7088, 7243f66e3c28ef7d20a2ab34b30c577fe6f1f4273145a3379be7d3b9fea625a1, 7667b3e5e69c6203451b915a7c3b8f2227630243dfaa6209b4beff8bcaa520ed, 7d7ccd876375c5eebcf2c8b37d39bfe3eaf1f509fe1bb9ce478ece0d7abfd274, 845de1a956040d6e66c06ad4f8acd0dcf78dc02b6434a95dfa9c4623f6bd07c3, 88ec1d463f4a7241a6cd5638bd5538efab076ac2553e73437a2b6d0924328423, 89aad11bff0ba0d654016e4e95b02f6f94b18f01f09475b83b0d983ed0764af2, 8a4ef80cf6dbce39425c82d90953189e14ff8fc4c69627a6f06d24565c3421ec, 8c8c72b6149130a65f7d69fb97fad7eedd7580fa07f863a62b4d72aa460951bc, 9121ad58f09f380d849ba89071899f8c48c436bac21f7a3aba084ea0861c16cd, 984154b2fe7ff4fae1bfa0136041b4d9605044042e12037d7de168098f07f0b4, 9bda679c0a2996e9562e2e8477891771c61e872cd226d441d3b17e907c42a762, 9f4404e77102d3778c31c9a88ef98e0e4ba792721edfbbb88cb164cbd1a4db61, a07994990f1976669d69febbe9603be9e10132fe9f6d6e8e4184fa91462cba72, a18aa476ad595ad3567df4fa98f3a615a3c6b6ac450c8dc3d2e95ce98c7634a7, a386c3666f529ec462fd4bfb2fe11ee25924ef4c0bd8a09836479cb900d8eac4, a39eb6928c17a779f4030bf6ac0eeec41f828a64140f2a06cb63b8658e589267, a3e786a3d2b8baa9c1fda58f2116542606e156bee898a6a2d485fd65790029f3, aa1c7587dc1edfa419a4b6a78efae6b6e6265038cf7124253502589805b55c25, aa89eb6107f9ec242faa91a24a099db0850b81b3a845d9e8d30a747e4770e7b2, b30450f0db56652e2652318b24f9a36fb04786af99c22995584766923bebec1e, b92a53b7853807b3f417e8aaab19662f3451480743c3fc6831b8131a5859bfce, basequill9.com, bb2d62df63ff1726eec5e17cc9e30850c39d0a15353aa267a916bcdb75d709c6, bd1b6bed346570b063a14e9f4f7ddf21b19f61dbe1f820e03401fe82c509fd7b, be4c116c7072b012dca6a5ba971d54800bdcc3bae7131f8aca621268b8527b74, bedc5ef2bc2ad17fd0d627b2539a47e6ad55f9b83cfe3febaf8de2ee32e9c9af, beefe66a3125211b8f62829521f59e50ed2a6f214129721cf3dbad6006f98c70, c1284e45e618b6ce2fa48aa7257f3b1b5bd7fe542efd24ebfd9c488a4a5dd048, c59ad0ccb24fd26854831a949138182a707b7f61480b743e118508d4cd424a36, d3552befdb5519741191cd15d8b6e5109c9f8bba584a4506b3c551253f993474, d6df4b637007ff7a81677e739277468e8448d361d3a3321e9175bb433a4c2f6b, d729286210cc1566ea7eef55258bc20fe94e418cb478ac5544feb288e2fb803c, d9ec29da13d670682f81f6bfb172bd3eea79486a0856578126889a8ed1a61db4, delta-canvas.com, e8fdb578177f84033916427efad848f72d8fd43e1672744fc625b5165f2feca7, ef3bec3fc56611025ea5c9e67197f70f8f9d625b3b08eaea7c444f7285264bad, f91311823973108b313e941881d0ba501569b59221585b05cb69d2baeba68a74, fdb0a9a7f5d181c2ac16938a37d7faa375121a945d2e0e3e5c6f3340f8bdf6a4, http://104.248.194.193/api/metrics/run, http://104.248.194.193/contact, https://basequill9.com/curl/av6t87xg9gon/ahlg4goj9kfsh1itrutp47.dat, https://basequill9.com/zyemb6slon_3vwvlkskdijurcyhy5cfntchnavrnmgu/hiddenfix/update, https://delta-canvas.com/zxc/kito, https://delta-canvas.com/zxc/mdw, https://questlyric8.com/api/metrics/run?event=pasted, questlyric8.com). malware_family_overlap: correlated malware family osx.amos (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0003 - Indicator corroborated by multiple independent sources: TI-2026-0003
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0003 (6 indicators: 25ce426b8b075dee1d250a417423b60d55c572a8b38641d919d87b83c4ea6edd, fbc460f7b29d7e709c28fc9368a592f3140fdb51fff5de54471450e250b6345a, https://yoauction.com/curl/b42a0ed9d1ecb72e42d6034502c304845d98805481d99cea4e259359f9ab206e, https://zanderrealestate.com/curl/85cb26206d920216eee0c5f67e8de516b4d55bd1752025bb3c08a069a44fdbdf, yoauction.com, zanderrealestate.com). malware_family_overlap: correlated malware family osx.macsync (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0007 - Indicator corroborated by multiple independent sources: TI-2026-0007
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0007 (19 indicators: http://102.33.78.165:43065/mozi.m, http://103.18.14.237:35291/mozi.m, http://103.186.77.81:45076/mozi.m, http://103.26.83.108:55431/mozi.m, http://103.82.121.182:52844/mozi.m, http://115.50.66.64:58386/mozi.m, http://119.152.228.80:36317/mozi.m, http://124.29.226.80:56932/mozi.m, http://175.107.217.82:48392/mozi.a, http://175.107.3.230:53543/mozi.m, http://183.253.69.180:45735/mozi.m, http://190.196.253.43:11724/mozi.m, http://190.196.253.46:10921/mozi.m, http://202.47.54.27:45758/mozi.m, http://202.70.139.77:49185/mozi.m, http://203.101.186.93:59346/mozi.7, http://203.99.56.135:39928/mozi.m, http://72.255.15.203:45769/mozi.m, http://72.255.32.109:53235/mozi.m). malware_family_overlap: correlated malware family elf.mozi (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0016 - Indicator corroborated by multiple independent sources: TI-2026-0016
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0016 (6 indicators: 193.143.1.247:8848, 41.68.226.249, 41.68.226.249:5554, 46.246.84.6, 46.246.84.6:8848, 5.175.169.212:7777). malware_family_overlap: correlated malware family win.dcrat (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0019 - Indicator corroborated by multiple independent sources: TI-2026-0019
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0019 (2 indicators: 174.129.92.184:8809, f47ed4ce3fb2d369dc31737419e1546abb3be79052b910e52347c05500d908ab). malware_family_overlap: correlated malware family win.grandoreiro (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0020 - Indicator corroborated by multiple independent sources: TI-2026-0020
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0020 (2 indicators: https://res.gridstack.cc/, media.hazelnook.cc). malware_family_overlap: correlated malware family win.acr_stealer (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0021 - Indicator corroborated by multiple independent sources: TI-2026-0021
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0021 (3 indicators: http://178.16.54.165/, http://31.56.19.29, http://45.13.186.37/noncrypt/21-32/hnmh.exe). malware_family_overlap: correlated malware family win.stealc (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0022 - Indicator corroborated by multiple independent sources: TI-2026-0022
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0022 (3 indicators: impact.hjdeboer.com, px-img.leewhitman-raymond.com, sso.ebeenj.com). malware_family_overlap: correlated malware family js.fakeupdates (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0023 - Indicator corroborated by multiple independent sources: TI-2026-0023
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0023 (5 indicators: 87c640d3184c17d3b446a72d5f13d643a774b4ecc7afbedfd4e8da7795ea8077, 8f096174b0ded0a598f634567c618e12808088848cd07eb99ca4ac57a744cdd9, b7a495f517b9bf23f529552b145121f922ab4915e24b663ae68b3007daea3804, d887f20ec383d7ce3a5727856bf7fa68ceb972108b6d0a5dd9924707e820dc24, e34c9d3d3a50be99609cc843f91bbfcd0d79853b8c373c5146bcbf77643fb8c2). malware_family_overlap: correlated malware family win.remoteadmin (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0025 - Indicator corroborated by multiple independent sources: TI-2026-0025
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0025 (3 indicators: http://123.143.141.75:10006/sshd, http://165.73.108.6:8025//sshd, http://174.71.237.86:1101/sshd). malware_family_overlap: correlated malware family elf.sshdoor (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0026 - Indicator corroborated by multiple independent sources: TI-2026-0026
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0026 (2 indicators: http://168.121.168.84/photo.scr, https://nomore.quest/questremoval.exe). malware_family_overlap: correlated malware family win.xmrig (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0028 - Indicator corroborated by multiple independent sources: TI-2026-0028
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0028 (2 indicators: 160.179.176.98:2222, ccb05e8e1b680a6766c9cfffe71e5543f0b9b0432d2ea10d8f4661188ec5b951). malware_family_overlap: correlated malware family win.meterpreter (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0029 - Indicator corroborated by multiple independent sources: TI-2026-0029
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0029 (11 indicators: 3a37758233921a3022659d0e1dfc62d61c990cd8e787512939dad90bb443203b, 5086d80f6e009feaccedf2c69368ddae803e11a8d7ffaafb4b790177828abc90, 586960df8bf559ffbba600f11917a99baed4a875cb7faa5eabc060bcde67277b, 7aac36e30a811f7463cfb882ee6ff76834a60428c436b0b3fa15ff8f94b8db51, 876cc349fd0bcea044f99178e7ab4911a2b078eba1612b7ad5db176e889451d7, 97eaa49999cbcc866fc30ca2ba20f2a1d4e9b01d1c824d3924a185683d2b87c5, aa52e1cbe3208208156ed785dfd651f758e4ef3fd58992144187500dd1159b2b, c78352eaf38880fbc3ce60b4eec4c577478d618c990bbe510dd1367ee3274824, cdcb1f84e63d751507c306ff5469d8e2773df0da132efcfd082483aad0d50bf9, e7f0d98ed2fd14827712e1e9ad514a4dc494a77ef30ae8bf25c599da1d1c9bad, f407f10ce043dce0f4a8aeed21912f20f21f613ec0fe495394451097dc8ced0b). malware_family_overlap: correlated malware family elf.bashlite (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0031 - Indicator corroborated by multiple independent sources: TI-2026-0031
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-24, not current risk; state is STALE._
**What changed:** No supporting evidence for 77 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0031 (3 indicators: http://130.94.30.168:8080/?h=130.94.30.168&p=8080&t=tcp&a=l32&stage=true, http://130.94.30.168:8080/?h=130.94.30.168&p=8080&t=tcp&a=l64&stage=true, http://150.109.94.129:443/?h=150.109.94.129&p=443&t=ws&a=l64&stage=true). malware_family_overlap: correlated malware family elf.snowlight (first seen 2026-09-22, last seen 2026-09-24; source date 2026-09-22; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0048 - Indicator corroborated by multiple independent sources: TI-2026-0048
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0048 (2 indicators: 138.124.14.35:9091, 93.152.214.199:8443). malware_family_overlap: correlated malware family elf.evilginx (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0049 - Indicator corroborated by multiple independent sources: TI-2026-0049
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0049 (2 indicators: 177.22.119.68:9001, 207.211.189.214:443). malware_family_overlap: correlated malware family win.danabot (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0050 - Indicator corroborated by multiple independent sources: TI-2026-0050
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0050 (3 indicators: chilloutvrmod.org, chilloutvrmodded.net, https://kittiesmc.com/ws). malware_family_overlap: correlated malware family unknown_stealer (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0051 - Indicator corroborated by multiple independent sources: TI-2026-0051
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0051 (2 indicators: https://89.46.235.116:80/, https://89.46.235.116:9443/). malware_family_overlap: correlated malware family win.metaencryptor (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0052 - Indicator corroborated by multiple independent sources: TI-2026-0052
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0052 (3 indicators: 1ca26b57598f79603d7e4da730c98965, 6161c1e746b8e29297917c72f93652a137691a3b9d4c6d6fbce38f80f7732d34, badbf7f86834fca16610045cb7c13159932bcd4b). malware_family_overlap: correlated malware family win.dboxagent (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0053 - Indicator corroborated by multiple independent sources: TI-2026-0053
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0053 (3 indicators: 833cdd365d2dd29832a711dc2da5a584, c13cea04f598e2b0c248d603a6e31bd13aabb64d8149c1b6a77b64e0b983a86f, f495880eb6ee7bb930a9957f092f395695cf89a4). malware_family_overlap: correlated malware family win.logedrut (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0054 - Indicator corroborated by multiple independent sources: TI-2026-0054
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0054 (3 indicators: 94ffe61fb9619a00d8c1066dc8728df2af733f0b9ca8783a93ecbe1e52e59562, dd63f54137cd8c2ba7bb43cb6a45db5b2238698c, e629a420112f2bcb593f5467a362a91a). malware_family_overlap: correlated malware family win.shimrat (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0055 - Indicator corroborated by multiple independent sources: TI-2026-0055
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0055 (3 indicators: 31edc1eef538fdb429601d26422834b3, 919f9a20b675968f038bf43c009611a697f11119e037ad577bca4bb2fe746f1c, 974abebcdf2bfcb5440d9590234b4814318698eb). malware_family_overlap: correlated malware family win.nanocore (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0056 - Indicator corroborated by multiple independent sources: TI-2026-0056
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0056 (3 indicators: 55d635733571cf404f3af64646dc97e9, 668dd8566eacd7b89dab013b36cccf0f94be8c4a, ce3d16f1bcb319135a99b10d4daa2a680c2cadadb8d8082b39d3696b7016e096). malware_family_overlap: correlated malware family win.gcleaner (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0057 - Indicator corroborated by multiple independent sources: TI-2026-0057
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0057 (4 indicators: 0eedde175f5d230ee129dc4add72be8a32e7c05a, 12651a9b77448b0bc439f301d24fc52cd331705f10cb58103f48a1d8b02caea2, 221e2c855e78d5cc7fb84738effb88bb11a47be6ce10530c909534e15f47e0b4, c705fea2fd2e6c119c1138f1b74cd798). malware_family_overlap: correlated malware family win.svcstealer (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0058 - Indicator corroborated by multiple independent sources: TI-2026-0058
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0058 (3 indicators: 0c7dd3b979c3fdeba56c6ae312345548, 2cbd1f5b16cc5e17be51a801de7fed705a2336a5, fb48f55e9e2b1ef2d904b0f06547ce698bcb151b43dd032fc7257a7c0f940bd4). malware_family_overlap: correlated malware family jar.crossrat (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0059 - Indicator corroborated by multiple independent sources: TI-2026-0059
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0059 (3 indicators: 541677c2ce44edbb6241907c36463e6ded77a9d7cdb48ceb4113f1111ad2f9e8, aafeaf4892cd200b9dd7b9e03259b49204d2973b, f5ec29d01c9adb0ecabb2da6bc8fb81a). malware_family_overlap: correlated malware family win.wannacryptor (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0060 - Indicator corroborated by multiple independent sources: TI-2026-0060
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0060 (2 indicators: blancharl.icu, courtoos.icu). malware_family_overlap: correlated malware family js.kongtuke (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0061 - Indicator corroborated by multiple independent sources: TI-2026-0061
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0061 (4 indicators: 46.246.12.23:32722, 46.246.12.23:7045, brain.dynip.se, jamesmore02.work.gd). malware_family_overlap: correlated malware family win.houdini (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0062 - Indicator corroborated by multiple independent sources: TI-2026-0062
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0062 (3 indicators: 94.154.43.83:8443, https://ns.devmicro7.workers.dev/zips/f2d0984b93e808eb.zip, sk.bumblemovies.com). malware_family_overlap: correlated malware family jar.microstealer (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-004:TI-2026-0063 - Indicator corroborated by multiple independent sources: TI-2026-0063
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-26, not current risk; state is STALE._
**What changed:** No supporting evidence for 75 day(s), past the 2-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-cluster, reliability D, confidence 0.15, supports] Threat-Ingest infrastructure cluster TI-2026-0063 (2 indicators: 2a018987d8fb348a3e5e05595afbcd4bfa5631b6e0df83219390cca2e5ea758a, https://theoremaoliveoil.com/wp-content/uploads/2019/04/pieletjf.exe). malware_family_overlap: correlated malware family win.koiloader (first seen 2026-09-24, last seen 2026-09-26; source date 2026-09-24; collected 2026-09-24T22:39:09+00:00)
**Score components:** {'base': 35.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.15, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-24 | **Recommended action:** Add to the active watchlist and block at available control points.
**Verification method:** Confirm the indicator no longer appears in egress or DNS telemetry after blocking.

## CTI-006:1.14.100.25 - Infrastructure enrichment observed for an indicator: 1.14.100.25
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-29, not current risk; state is STALE._
**What changed:** No supporting evidence for 72 day(s), past the 3-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-censys, reliability C, confidence 0.35, supports] censys enrichment context for 1.14.100.25: ASN=AS45090; network=TENCENT-NET-AP - Shenzhen Tencent Computer Systems Company Limited; country=CN; tags=FRPS, HTTP, MYSQL, OPENVPN; resolved_ips=1.14.100.25; TLS fingerprints=c63c1822a564a1e6f7483f6bc20e5105e9e3c0818ab9c98ae372e3d753771cc5, d8df8a4a64ecf6094fd09b928751376f7dc5246182bd422338f6fe1b8ef64995; open_ports=443, 1194, 3306, 7000, 18080; service_count=6. Context only; this observation alone does not establish maliciousness. (first seen 2026-09-26, last seen 2026-09-29; source date 2026-09-26; collected 2026-09-29T22:50:23+00:00)
**Score components:** {'base': 15.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.35, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-29 | **Recommended action:** Review the provider context and correlate it with independent telemetry before taking action.
**Verification method:** Re-query the provider and compare its latest observation; absence alone is not remediation.

## CTI-006:103.42.30.245 - Infrastructure enrichment observed for an indicator: 103.42.30.245
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-29, not current risk; state is STALE._
**What changed:** No supporting evidence for 72 day(s), past the 3-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-censys, reliability C, confidence 0.35, supports] censys enrichment context for 103.42.30.245: ASN=AS62468; network=HKCLOUDX - VpsQuan L.L.C.; country=HK; tags=DCERPC, HTTP, SMB, UNKNOWN; resolved_ips=103.42.30.245; related_domains=usdt888.club, winapp.work; TLS fingerprints=372eea056604a6dcd33cc585789e7a314125d80f32cd31be3cc14195e8ecd512; open_ports=135, 139, 445, 5357, 8020, 8027, 8383, 8443; service_count=8. Context only; this observation alone does not establish maliciousness. (first seen 2026-09-26, last seen 2026-09-29; source date 2026-09-26; collected 2026-09-29T22:50:23+00:00)
**Score components:** {'base': 15.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.35, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-29 | **Recommended action:** Review the provider context and correlate it with independent telemetry before taking action.
**Verification method:** Re-query the provider and compare its latest observation; absence alone is not remediation.

## CTI-006:120.46.128.236 - Infrastructure enrichment observed for an indicator: 120.46.128.236
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-29, not current risk; state is STALE._
**What changed:** No supporting evidence for 72 day(s), past the 3-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-censys, reliability C, confidence 0.35, supports] censys enrichment context for 120.46.128.236: ASN=AS55990; network=HWCSNET - Huawei Cloud Service data center; country=CN; tags=HTTP, SSH; resolved_ips=120.46.128.236; open_ports=22, 3000, 8100, 9000, 9001; service_count=5. Context only; this observation alone does not establish maliciousness. (first seen 2026-09-26, last seen 2026-09-29; source date 2026-09-26; collected 2026-09-29T22:50:23+00:00)
**Score components:** {'base': 15.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.35, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-29 | **Recommended action:** Review the provider context and correlate it with independent telemetry before taking action.
**Verification method:** Re-query the provider and compare its latest observation; absence alone is not remediation.

## CTI-006:130.94.29.211 - Infrastructure enrichment observed for an indicator: 130.94.29.211
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-29, not current risk; state is STALE._
**What changed:** No supporting evidence for 72 day(s), past the 3-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-censys, reliability C, confidence 0.35, supports] censys enrichment context for 130.94.29.211: ASN=AS154177; network=LIGHT4-AS-AP - LIGHT NODE LIMITED; country=KR; tags=DNS, HTTP, MYSQL, SSH; resolved_ips=130.94.29.211; TLS fingerprints=58e429f0a00f76931da8488aee9bd0e62f03066388991811b7db4b1461923874; open_ports=22, 53, 80, 443, 888, 3306, 8080, 8088, 8090, 8888, 9999; service_count=11. Context only; this observation alone does not establish maliciousness. (first seen 2026-09-26, last seen 2026-09-29; source date 2026-09-26; collected 2026-09-29T22:50:23+00:00)
**Score components:** {'base': 15.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.35, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-29 | **Recommended action:** Review the provider context and correlate it with independent telemetry before taking action.
**Verification method:** Re-query the provider and compare its latest observation; absence alone is not remediation.

## CTI-006:139.99.88.62 - Infrastructure enrichment observed for an indicator: 139.99.88.62
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-29, not current risk; state is STALE._
**What changed:** No supporting evidence for 72 day(s), past the 3-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-censys, reliability C, confidence 0.35, supports] censys enrichment context for 139.99.88.62: ASN=AS16276; network=OVH - OVH SAS; country=SG; tags=HTTP, SSH; resolved_ips=139.99.88.62; related_domains=62.ip-139-99-88.net, vps-e95c3321.vps.ovh.ca; open_ports=22, 8080; service_count=2. Context only; this observation alone does not establish maliciousness. (first seen 2026-09-26, last seen 2026-09-29; source date 2026-09-26; collected 2026-09-29T22:50:23+00:00)
**Score components:** {'base': 15.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.35, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-29 | **Recommended action:** Review the provider context and correlate it with independent telemetry before taking action.
**Verification method:** Re-query the provider and compare its latest observation; absence alone is not remediation.

## CTI-006:155.103.71.233 - Infrastructure enrichment observed for an indicator: 155.103.71.233
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-29, not current risk; state is STALE._
**What changed:** No supporting evidence for 72 day(s), past the 3-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-censys, reliability C, confidence 0.35, supports] censys enrichment context for 155.103.71.233: ASN=AS44382; network=WhiteLabel - Fiba Cloud Operation Company, LLC; country=TR; resolved_ips=155.103.71.233; service_count=0. Context only; this observation alone does not establish maliciousness. (first seen 2026-09-26, last seen 2026-09-29; source date 2026-09-26; collected 2026-09-29T22:50:23+00:00)
**Score components:** {'base': 15.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.35, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-29 | **Recommended action:** Review the provider context and correlate it with independent telemetry before taking action.
**Verification method:** Re-query the provider and compare its latest observation; absence alone is not remediation.

## CTI-006:162.14.107.40 - Infrastructure enrichment observed for an indicator: 162.14.107.40
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-29, not current risk; state is STALE._
**What changed:** No supporting evidence for 72 day(s), past the 3-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-censys, reliability C, confidence 0.35, supports] censys enrichment context for 162.14.107.40: ASN=AS45090; network=TENCENT-NET-AP - Shenzhen Tencent Computer Systems Company Limited; country=CN; tags=HTTP; resolved_ips=162.14.107.40; open_ports=8082; service_count=1. Context only; this observation alone does not establish maliciousness. (first seen 2026-09-26, last seen 2026-09-29; source date 2026-09-26; collected 2026-09-29T22:50:23+00:00)
**Score components:** {'base': 15.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.35, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-29 | **Recommended action:** Review the provider context and correlate it with independent telemetry before taking action.
**Verification method:** Re-query the provider and compare its latest observation; absence alone is not remediation.

## CTI-006:23.159.160.195 - Infrastructure enrichment observed for an indicator: 23.159.160.195
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-29, not current risk; state is STALE._
**What changed:** No supporting evidence for 72 day(s), past the 3-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-censys, reliability C, confidence 0.35, supports] censys enrichment context for 23.159.160.195: ASN=AS26548; network=PUREVOLTAGE-INC - PureVoltage Hosting Inc.; country=US; tags=HTTP; resolved_ips=23.159.160.195; open_ports=8888; service_count=1. Context only; this observation alone does not establish maliciousness. (first seen 2026-09-26, last seen 2026-09-29; source date 2026-09-26; collected 2026-09-29T22:50:23+00:00)
**Score components:** {'base': 15.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.35, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-29 | **Recommended action:** Review the provider context and correlate it with independent telemetry before taking action.
**Verification method:** Re-query the provider and compare its latest observation; absence alone is not remediation.

## CTI-006:43.173.38.253 - Infrastructure enrichment observed for an indicator: 43.173.38.253
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-29, not current risk; state is STALE._
**What changed:** No supporting evidence for 72 day(s), past the 3-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-censys, reliability C, confidence 0.35, supports] censys enrichment context for 43.173.38.253: ASN=AS132203; network=TENCENT-NET-AP-CN - Tencent Building, Kejizhongyi Avenue; country=ID; resolved_ips=43.173.38.253; service_count=0. Context only; this observation alone does not establish maliciousness. (first seen 2026-09-26, last seen 2026-09-29; source date 2026-09-26; collected 2026-09-29T22:50:23+00:00)
**Score components:** {'base': 15.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.35, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-29 | **Recommended action:** Review the provider context and correlate it with independent telemetry before taking action.
**Verification method:** Re-query the provider and compare its latest observation; absence alone is not remediation.

## CTI-006:45.76.110.248 - Infrastructure enrichment observed for an indicator: 45.76.110.248
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-29, not current risk; state is STALE._
**What changed:** No supporting evidence for 72 day(s), past the 3-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-censys, reliability C, confidence 0.35, supports] censys enrichment context for 45.76.110.248: ASN=AS20473; network=AS-VULTR - The Constant Company, LLC; country=JP; tags=HTTP, SSH; resolved_ips=45.76.110.248; related_domains=tokyo.getallnodes.com; open_ports=22, 443, 8082, 8084; service_count=4. Context only; this observation alone does not establish maliciousness. (first seen 2026-09-26, last seen 2026-09-29; source date 2026-09-26; collected 2026-09-29T22:50:23+00:00)
**Score components:** {'base': 15.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.35, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-29 | **Recommended action:** Review the provider context and correlate it with independent telemetry before taking action.
**Verification method:** Re-query the provider and compare its latest observation; absence alone is not remediation.

## CTI-006:64.118.132.68 - Infrastructure enrichment observed for an indicator: 64.118.132.68
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-29, not current risk; state is STALE._
**What changed:** No supporting evidence for 72 day(s), past the 3-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-censys, reliability C, confidence 0.35, supports] censys enrichment context for 64.118.132.68: ASN=AS138997; network=EDCL-AS-AP - Eons Data Communications Limited; country=HK; tags=HTTP, SSH, UNKNOWN; resolved_ips=64.118.132.68; open_ports=22, 8082, 8083, 44321, 44322, 44323; service_count=6. Context only; this observation alone does not establish maliciousness. (first seen 2026-09-26, last seen 2026-09-29; source date 2026-09-26; collected 2026-09-29T22:50:23+00:00)
**Score components:** {'base': 15.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.35, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-29 | **Recommended action:** Review the provider context and correlate it with independent telemetry before taking action.
**Verification method:** Re-query the provider and compare its latest observation; absence alone is not remediation.

## CTI-006:89.106.83.156 - Infrastructure enrichment observed for an indicator: 89.106.83.156
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-29, not current risk; state is STALE._
**What changed:** No supporting evidence for 72 day(s), past the 3-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-censys, reliability C, confidence 0.35, supports] censys enrichment context for 89.106.83.156: ASN=AS200051; network=VPSLab-Networks - RIZKI ABDUL AZIS; country=DE; tags=DCERPC, HTTP, RDP, SMB, UNKNOWN, WINRM; resolved_ips=89.106.83.156; TLS fingerprints=9f73a80b2d9c8059a7e19ba1f0156ac6d3b775625e9b1f5e322ba1bc4a99dd09; open_ports=135, 139, 445, 3389, 5985, 47001; service_count=6. Context only; this observation alone does not establish maliciousness. (first seen 2026-09-26, last seen 2026-09-29; source date 2026-09-26; collected 2026-09-29T22:50:23+00:00)
**Score components:** {'base': 15.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.35, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-29 | **Recommended action:** Review the provider context and correlate it with independent telemetry before taking action.
**Verification method:** Re-query the provider and compare its latest observation; absence alone is not remediation.

## CTI-006:93.177.77.234 - Infrastructure enrichment observed for an indicator: 93.177.77.234
**Severity:** low | **Score:** 5.25 | **State:** STALE _Score and severity reflect the last active measurement on 2026-09-29, not current risk; state is STALE._
**What changed:** No supporting evidence for 72 day(s), past the 3-day freshness window for this finding type.
**Why reported today:** deadline passed
**Independent sources:** 1
**Addresses:** PIR-005
**Evidence:**
- **Automated inference:** [threat-ingest-censys, reliability C, confidence 0.35, supports] censys enrichment context for 93.177.77.234: ASN=AS55933; network=CLOUDIE-AS-AP - Cloudie Limited; country=HK; tags=HTTP; resolved_ips=93.177.77.234; related_domains=jutbh.my, se123.b28a8.cyou, sjytd.win, yy11.win, yy16.my; TLS fingerprints=cf93931ecbc1db8a6c170a718b52e37cb017bc1f96cc247f14528b5632594709; open_ports=443, 8080, 9000, 18080; service_count=4. Context only; this observation alone does not establish maliciousness. (first seen 2026-09-26, last seen 2026-09-29; source date 2026-09-26; collected 2026-09-29T22:50:23+00:00)
**Score components:** {'base': 15.0, 'amplifier_factor': 1.0, 'source_confidence': 1.0, 'signal_confidence': 0.35, 'asset_multiplier': 1.0}
**Owner:** Unassigned (synthetic) | **Deadline:** 2026-10-29 | **Recommended action:** Review the provider context and correlate it with independent telemetry before taking action.
**Verification method:** Re-query the provider and compare its latest observation; absence alone is not remediation.
