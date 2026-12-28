# hep-xsec Verification & Provenance Report

This document is generated deterministically by `cargo run --locked --offline -p xtask -- verification-report`
from the curated, immutable physics reference packs in `crates/hep-xsec-data/`
and their 1-to-1 golden transcription & derivation ledgers (`provenance/golden_values.toml`, `provenance/golden_br.toml`).

## 1. Bundled Pack Inventory

| Pack | Edition | License | Processes | Unique Slugs | BRs | CSV Tables | Uncompressed Bytes | Superseded By |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `pdg-br` | `2026` | `CC-BY-4.0` | 0 | 0 | 24 | 0 | 11761 | — |
| `lhc-top` | `2026.12` | `LicenseRef-LHCTopWG-Mixed` | 12 | 6 | 0 | 0 | 18523 | — |
| `lhc-top-rare` | `2025.05` | `CC-BY-4.0` | 3 | 2 | 0 | 0 | 4900 | — |
| `lhc-higgs-wg` | `yr4` | `LicenseRef-LHCHWG-Mixed` | 12 | 12 | 13 | 24 | 53436 | lhc-higgs-wg@r5-2026 (LHCHWG Report 5, arXiv:2611.26281, production cross sections only) |
| `lhc-higgs-wg` | `interim-2024` | `LicenseRef-LHCHWG-Mixed` | 12 | 12 | 0 | 1 | 17181 | lhc-higgs-wg@r5-2026 (LHCHWG Report 5, arXiv:2611.26281, production cross sections only) |
| `lhc-higgs-wg` | `r5-2026` | `CC-BY-4.0` | 30 | 10 | 0 | 30 | 49403 | — |

- **Totals:** 6 bundled packs, 20 bibliographic sources, 69 process records, 37 branching ratios, 55 CSV tables.
- **Uncompressed footprint:** `packs/` = 155204 bytes, `provenance/` = 364700 bytes, **total = 519904 bytes (507.7 KB)** — well under the `1500000` byte (1.5 MB) cap.
- **Provenance ledger coverage:** **100% 1-to-1** across all 69 bundled processes (`golden_values.toml`: 517 `[[golden]]` + 6 `[[golden_param]]` exact-node central + uncertainty checks) and all 37 bundled branching ratios (`golden_br.toml`: 76 `[[golden_br]]` exact central + uncertainty checks, with all derived entries explicitly tagged `derived = true` and recomputed from their declared inputs).
- **Scoped edition supersession (`ProcessesOnly` + `XS025`):** `lhc-higgs-wg@r5-2026` (LHCHWG Report 5, `arXiv:2611.26281` / `LHCHWG-2026-005`, `CC-BY-4.0`) is bundled and active alongside immutable `lhc-higgs-wg@yr4` and `lhc-higgs-wg@interim-2024`. Both legacy Higgs editions attach `supersession_scope = ProcessesOnly` outside their content SHA-256, so unpinned Higgs production lookups (e.g. `lhc-higgs-wg:ggf` at `13.0`, `13.6`, or `14.0` TeV) automatically resolve to `r5-2026` (emitting `XS025 EDITION_AUTO_RESOLVED` in `build_lock` and a one-time `XsecLintWarning` in Python), explicit `pack@edition:slug` pins always resolve to the pinned edition (emitting `XS017 STALE_PACK_EDITION` when targeting superseded production cross sections), and `lhc-higgs-wg:br_h_to_*` branching ratios resolve cleanly to `yr4` with zero `XS017` warnings.

## 2. Licensing & Primary-Source Policy

- **Honest per-pack and per-source licensing:** Every `[[source]]` carries explicit `kind` and `license` fields, and `xtask verify-packs` enforces that no pack may declare `CC-BY-4.0` if any entry cites a non-CC source.
  - `pdg-br@2026`, `lhc-top-rare@2025.05`, and `lhc-higgs-wg@r5-2026` are purely `CC-BY-4.0` (peer-reviewed open-access papers and CERN/arXiv reports: PDG 2024/2026, `Buonocore:2023ljm`, `vanBeekveld:2025ghw`, and LHCHWG Report 5 `arXiv:2611.26281` / `LHCHWG-2026-005`, transcribed verbatim from the `CC-BY-4.0` arXiv LaTeX tables).
  - `lhc-top@2026.12` declares `LicenseRef-LHCTopWG-Mixed`: single-top cross sections come from `ATL-PHYS-PUB-2025-035` (CDS 2942746, `CC-BY-4.0`), while `ttbar` and `ttz` (`ttz_mt_scan`) come from LHCTopWG CERN TWiki summary tables (`LicenseRef-LHCTopWG-TWiki`, which carry no explicit Creative Commons license) with theory papers cited in `method_refs`.
  - `lhc-higgs-wg@yr4` and `lhc-higgs-wg@interim-2024` declare `LicenseRef-LHCHWG-Mixed`: published report tables come from `CERN-2017-002-M` and `LHCHWG-2024-001` (`CC-BY-4.0`), while TWiki-sourced entries (`twh` at 13 TeV and `ggzh` at 13.6 TeV) explicitly cite `LicenseRef-LHCHWG-TWiki` with `method_refs`.
- **Scoped supersession tracking (`XS017` & `XS025`):** Immutable `pack.toml` files do not hardcode `superseded_by`. Supersession of `lhc-higgs-wg@{yr4,interim-2024}` production cross sections by `lhc-higgs-wg@r5-2026 (LHCHWG Report 5, arXiv:2611.26281, production cross sections only)` is attached via `BundledPack` metadata (`SupersessionScope::ProcessesOnly`) strictly outside each pack's content SHA-256: unpinned production lookups auto-resolve to `r5-2026` (`XS025 EDITION_AUTO_RESOLVED`), pinned legacy production lookups emit `XS017 STALE_PACK_EDITION`, and YR4 Higgs branching-ratio lookups remain authoritative with zero `XS017` warnings.
- **100% entry provenance & BibTeX LaTeX hygiene:** Every bundled process and BR declares a structured `[origin]` (`transcribed` locator + printed string, or `derived` op + inputs verified by algebraic recomputation) and LaTeX `symbol`, and every BibTeX record is checked for zero unescaped bare `_` or `^` outside math mode (`$...$`).
- **PDG extraction helper:** `xtask/scripts/extract_pdg_br.py` provides a maintenance helper for querying `pdg.connect()` or local CSV snapshots; PDG mode IDs and curated provenance locators are manually verified against PDG summary tables and checked against `provenance/golden_br.toml`.

## 3. Per-Pack Verification & Primary Citations

### `pdg-br@2026` (`CC-BY-4.0`)

#### Sources & Per-Source Licensing

| Key | Kind | License | DOI | arXiv | Reference URL |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `PDG:2024` | `paper` | `CC-BY-4.0` | `10.1103/PhysRevD.110.030001` | — | https://pdg.lbl.gov/ |
| `PDG:2026` | `paper` | `CC-BY-4.0` | `10.1142/S0217751X26300115` | — | https://pdg.lbl.gov/ |

#### Branching Ratios (24)

| Branching Ratio | Tag | Origin | Kind / Nodes | Source | Provenance Table |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `pdg-br:w_to_enu` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (W -> e+ nu) |
| `pdg-br:w_to_munu` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (W -> mu+ nu) |
| `pdg-br:w_to_taunu` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (W -> tau+ nu) |
| `pdg-br:w_to_lnu_1f` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (W -> l+ nu, single flavor average) |
| `pdg-br:w_to_lnu` | `pdg-2026` | `derived` | scalar (1) | `PDG:2024` | Derived (scale x 3.0): 3 * pdg-br:w_to_lnu_1f (3-flavor sum assuming lepton universality) |
| `pdg-br:w_to_qq` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (W -> hadrons) |
| `pdg-br:z_to_ee` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (Z -> e+ e-) |
| `pdg-br:z_to_mumu` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (Z -> mu+ mu-) |
| `pdg-br:z_to_tautau` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (Z -> tau+ tau-) |
| `pdg-br:z_to_emu` | `pdg-2026` | `derived` | scalar (1) | `PDG:2024` | Derived (sum): pdg-br:z_to_ee + pdg-br:z_to_mumu |
| `pdg-br:z_to_ll` | `pdg-2026` | `derived` | scalar (1) | `PDG:2024` | Derived (sum): pdg-br:z_to_ee + pdg-br:z_to_mumu + pdg-br:z_to_tautau |
| `pdg-br:z_to_nunu` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (Z -> invisible, (20.000 +/- 0.055)%) |
| `pdg-br:z_to_qq` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (Z -> hadrons) |
| `pdg-br:t_to_wb` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2026` | PDG 2026 Top Quark Summary Table — ratio Gamma(W b) / Gamma(W q), NOT absolute BR(t -> W b) |
| `pdg-br:t_to_enub` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2026` | Quarks Summary Table p. 2 (t -> e nu_e b) |
| `pdg-br:t_to_munub` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2026` | Quarks Summary Table p. 2 (t -> mu nu_mu b) |
| `pdg-br:t_to_taunub` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2026` | Quarks Summary Table p. 2 (t -> tau nu_tau b) |
| `pdg-br:t_to_qqb` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2026` | Quarks Summary Table p. 2 (t -> q q' b) |
| `pdg-br:tau_to_enunu` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2026` | Leptons Summary Table p. 3 (tau- -> e- nubar_e nu_tau) |
| `pdg-br:tau_to_mununu` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2026` | Leptons Summary Table p. 3 (tau- -> mu- nubar_mu nu_tau) |
| `pdg-br:tau_to_lnunu` | `pdg-2026` | `derived` | scalar (1) | `PDG:2026` | Derived (sum): pdg-br:tau_to_enunu + pdg-br:tau_to_mununu |
| `pdg-br:tau_to_hadnu` | `pdg-2026` | `derived` | scalar (1) | `PDG:2026` | Derived (one_minus): 1 - (pdg-br:tau_to_enunu + pdg-br:tau_to_mununu) |
| `pdg-br:tau_to_pinu` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2026` | Leptons Summary Table p. 3 (tau- -> pi- nu_tau) |
| `pdg-br:tau_to_rhonu` | `pdg-2026` | `transcribed` | scalar (1) | `PDG:2026` | Leptons Summary Table p. 3 (tau- -> pi- pi0 nu_tau) |

### `lhc-top@2026.12` (`LicenseRef-LHCTopWG-Mixed`)

#### Sources & Per-Source Licensing

| Key | Kind | License | DOI | arXiv | Reference URL |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ATLAS:2025stp` | `report` | `CC-BY-4.0` | — | — | https://cds.cern.ch/record/2942746 |
| `Ball:2022hsh` | `paper` | `CC-BY-4.0` | `10.1088/1361-6471/ac7216` | `arXiv:2203.05506` | — |
| `Campbell:2020fhf` | `paper` | `CC-BY-4.0` | `10.1007/JHEP02(2021)040` | `arXiv:2012.01574` | — |
| `Czakon:2011xx` | `paper` | `CC-BY-4.0` | `10.1016/j.cpc.2014.06.021` | `arXiv:1112.5675` | — |
| `Czakon:2013goa` | `paper` | `LicenseRef-APS-Copyright` | `10.1103/PhysRevLett.110.252004` | `arXiv:1303.6254` | — |
| `Kidonakis:2021vob` | `paper` | `CC-BY-4.0` | `10.1007/JHEP05(2021)278` | `arXiv:2102.11300` | — |
| `Kulesza:2018tqz` | `paper` | `CC-BY-4.0` | `10.1140/epjc/s10052-019-6746-z` | `arXiv:1812.08622` | — |
| `LHCTopWG:TTZ` | `twiki` | `LicenseRef-LHCTopWG-TWiki` | — | — | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/TopXRef |
| `LHCTopWG:TtbarNNLO` | `twiki` | `LicenseRef-LHCTopWG-TWiki` | — | — | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/TtbarNNLO |
| `Liu:2018gxa` | `paper` | `CC-BY-4.0` | `10.1103/PhysRevD.98.071501` | `arXiv:1807.03835` | — |

#### Cross-Section Processes (12)

| Process | `sqrt(s)` [TeV] | Order | PDF Set | `m_top` [GeV] | CC | EW | Unit | Grid | Source | Provenance Table |
| :--- | ---: | :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `lhc-top:ttbar` | 13.0 | NNLO+NNLL | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | scalar (1) | `LHCTopWG:TtbarNNLO` | LHCTopWG TtbarNNLO TWiki summary table (PDF4LHC21; quadrature total includes scale, pdf_alphas, +/-1 GeV m_top) |
| `lhc-top:ttbar` | 13.6 | NNLO+NNLL | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | scalar (1) | `LHCTopWG:TtbarNNLO` | LHCTopWG TtbarNNLO TWiki summary table (PDF4LHC21; quadrature total includes scale, pdf_alphas, +/-1 GeV m_top) |
| `lhc-top:single_top_tchan` | 13.0 | NNLO QCD | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `pb` | scalar (1) | `ATLAS:2025stp` | ATL-PHYS-PUB-2025-035 (CDS 2942746) Table 24 (t-channel t+tbar, 13 TeV, PDF4LHC21) |
| `lhc-top:single_top_tchan` | 13.6 | NNLO QCD | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `pb` | scalar (1) | `ATLAS:2025stp` | ATL-PHYS-PUB-2025-035 (CDS 2942746) Table 25 (t-channel t+tbar, 13.6 TeV, PDF4LHC21) |
| `lhc-top:single_top_schan` | 13.0 | NNLO QCD | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `pb` | scalar (1) | `ATLAS:2025stp` | ATL-PHYS-PUB-2025-035 (CDS 2942746) Table 38 (s-channel t+tbar, 13 TeV, PDF4LHC21) |
| `lhc-top:single_top_schan` | 13.6 | NNLO QCD | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `pb` | scalar (1) | `ATLAS:2025stp` | ATL-PHYS-PUB-2025-035 (CDS 2942746) Table 39 (s-channel t+tbar, 13.6 TeV, PDF4LHC21) |
| `lhc-top:single_top_tw` | 13.0 | NLO+NNLL QCD | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `pb` | scalar (1) | `ATLAS:2025stp` | ATL-PHYS-PUB-2025-035 (CDS 2942746) Table 52 (tW+tbarW, 13 TeV, PDF4LHC21) |
| `lhc-top:single_top_tw` | 13.6 | NLO+NNLL QCD | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `pb` | scalar (1) | `ATLAS:2025stp` | ATL-PHYS-PUB-2025-035 (CDS 2942746) Table 53 (tW+tbarW, 13.6 TeV, PDF4LHC21) |
| `lhc-top:ttz` | 13.0 | NLO+NNLL QCD | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | scalar (1) | `LHCTopWG:TTZ` | LHCTopWG TopXRef TWiki ttZ NLO+NNLL summary table (PDF4LHC21, m_t=172.5 GeV) |
| `lhc-top:ttz` | 13.6 | NLO+NNLL QCD | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | scalar (1) | `LHCTopWG:TTZ` | LHCTopWG TopXRef TWiki ttZ NLO+NNLL summary table (PDF4LHC21, m_t=172.5 GeV) |
| `lhc-top:ttz_mt_scan` | 13.0 | NLO+NNLL QCD | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | 1D `m_top` (3 nodes) | `LHCTopWG:TTZ` | LHCTopWG TopXRef TWiki ttZ NLO+NNLL m_top scan table (PDF4LHC21, mu_0=H_T/2) |
| `lhc-top:ttz_mt_scan` | 13.6 | NLO+NNLL QCD | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | 1D `m_top` (3 nodes) | `LHCTopWG:TTZ` | LHCTopWG TopXRef TWiki ttZ NLO+NNLL m_top scan table (PDF4LHC21, mu_0=H_T/2) |

### `lhc-top-rare@2025.05` (`CC-BY-4.0`)

#### Sources & Per-Source Licensing

| Key | Kind | License | DOI | arXiv | Reference URL |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `Buonocore:2023ljm` | `paper` | `CC-BY-4.0` | `10.1103/PhysRevLett.131.231901` | `arXiv:2306.16311` | — |
| `vanBeekveld:2025ghw` | `paper` | `CC-BY-4.0` | `10.1007/JHEP10(2025)209` | `arXiv:2505.10381` | — |

#### Cross-Section Processes (3)

| Process | `sqrt(s)` [TeV] | Order | PDF Set | `m_top` [GeV] | CC | EW | Unit | Grid | Source | Provenance Table |
| :--- | ---: | :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `lhc-top-rare:ttw` | 13.0 | NNLO QCD (approx) + NLO EW | `NNPDF3.1-luxqed` | 173.2 | `included` | `incl:add` | `fb` | scalar (1) | `Buonocore:2023ljm` | PRL 131 (2023) 231901 Table I (NNLO QCD approx + NLO EW, NNPDF3.1-luxqed, m_t=173.2 GeV) |
| `lhc-top-rare:tttt` | 13.0 | NLO (QCD+EW) + NLL' | `LUXqed_plus_PDF4LHC15_nnlo_100` | 172.5 | `self` | `incl:add` | `fb` | scalar (1) | `vanBeekveld:2025ghw` | JHEP 10 (2025) 209 Table 1 (NLO(QCD+EW)+NLL', mu_0=Q/2; primary paper prediction) |
| `lhc-top-rare:tttt` | 13.6 | NLO (QCD+EW) + NLL' | `LUXqed_plus_PDF4LHC15_nnlo_100` | 172.5 | `self` | `incl:add` | `fb` | scalar (1) | `vanBeekveld:2025ghw` | JHEP 10 (2025) 209 Table 1 (NLO(QCD+EW)+NLL', mu_0=Q/2; primary paper prediction) |

### `lhc-higgs-wg@yr4` (`LicenseRef-LHCHWG-Mixed`)

> Note: Marked `superseded_by = "lhc-higgs-wg@r5-2026 (LHCHWG Report 5, arXiv:2611.26281, production cross sections only)"` on `BundledPack` metadata (triggers `XS017` info lint for production cross-section use only; BR-only use is unaffected).

#### Sources & Per-Source Licensing

| Key | Kind | License | DOI | arXiv | Reference URL |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `LHCHWG:YR4TWiki` | `twiki` | `LicenseRef-LHCHWG-TWiki` | — | — | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/CERNYellowReportPageAt13TeV |
| `LHCHXSWG:2016yr4` | `report` | `CC-BY-4.0` | `10.23731/CYRM-2017-002` | `arXiv:1610.07922` | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/CERNYellowReportPageAt13TeV |

#### Cross-Section Processes (12)

| Process | `sqrt(s)` [TeV] | Order | PDF Set | `m_top` [GeV] | CC | EW | Unit | Grid | Source | Provenance Table |
| :--- | ---: | :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `lhc-higgs-wg:ggf` | 13.0 | N3LO QCD + NLO EW | `PDF4LHC15_nnlo_30` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) ggF N3LO table |
| `lhc-higgs-wg:vbf` | 13.0 | NNLO QCD (DIS) + NLO EW | `PDF4LHC15_nnlo_100` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) VBF table |
| `lhc-higgs-wg:wh` | 13.0 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `included` | `incl:mult` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) WH total table |
| `lhc-higgs-wg:wph` | 13.0 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `excluded` | `incl:mult` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) W+H table |
| `lhc-higgs-wg:wmh` | 13.0 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `excluded` | `incl:mult` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) W-H table |
| `lhc-higgs-wg:zh` | 13.0 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) ZH total table |
| `lhc-higgs-wg:ggzh` | 13.0 | NLO+NLL QCD | `PDF4LHC15_nnlo_mc` | 172.5 | `self` | `none` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) gg->ZH table |
| `lhc-higgs-wg:tth` | 13.0 | NLO QCD + NLO EW | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `self` | `incl:add` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) ttH table |
| `lhc-higgs-wg:th_tchan` | 13.0 | NLO QCD (5FS) | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `included` | `none` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) tH t-channel table |
| `lhc-higgs-wg:th_schan` | 13.0 | NLO QCD (5FS) | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `included` | `none` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) tH s-channel table |
| `lhc-higgs-wg:twh` | 13.0 | NLO QCD (DR2) | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `included` | `none` | `pb` | 1D `m_h` (1 node) | `LHCHWG:YR4TWiki` | CERNYellowReportPageAt13TeV TWiki tH W-associated (DR2) table at m_H = 125.00 GeV |
| `lhc-higgs-wg:bbh` | 13.0 | NNLO 5FS + NLO 4FS (Santander) | `PDF4LHC15_nnlo_100` | 172.5 | `self` | `none` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) bbH (Santander matching) table |

#### Branching Ratios (13)

| Branching Ratio | Tag | Origin | Kind / Nodes | Source | Provenance Table |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `lhc-higgs-wg:br_h_to_bb` | `yr4` | `transcribed` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) Higgs -> 2 fermions (bb) |
| `lhc-higgs-wg:br_h_to_tautau` | `yr4` | `transcribed` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) Higgs -> 2 fermions (tautau) |
| `lhc-higgs-wg:br_h_to_mumu` | `yr4` | `transcribed` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) Higgs -> 2 fermions (mumu) |
| `lhc-higgs-wg:br_h_to_gamgam` | `yr4` | `transcribed` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) Higgs -> 2 gauge bosons (gamgam) |
| `lhc-higgs-wg:br_h_to_zgam` | `yr4` | `transcribed` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) Higgs -> 2 gauge bosons (Zgam) |
| `lhc-higgs-wg:br_h_to_ww` | `yr4` | `transcribed` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) Higgs -> 2 gauge bosons (WW) |
| `lhc-higgs-wg:br_h_to_zz` | `yr4` | `transcribed` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) Higgs -> 2 gauge bosons (ZZ) |
| `lhc-higgs-wg:br_h_to_4e` | `yr4` | `transcribed` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) Higgs -> 4 fermions (4e) |
| `lhc-higgs-wg:br_h_to_2e2mu` | `yr4` | `transcribed` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) Higgs -> 4 fermions (2e2mu) |
| `lhc-higgs-wg:br_h_to_4l` | `yr4` | `transcribed` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) Higgs -> 4 fermions (4l, l=e,mu) |
| `lhc-higgs-wg:br_h_to_4l_emt` | `yr4` | `transcribed` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) Higgs -> 4 fermions (4l, l=e,mu,tau) |
| `lhc-higgs-wg:br_h_to_2l2nu` | `yr4` | `transcribed` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) Higgs -> 4 fermions (2l2nu, l=e,mu) |
| `lhc-higgs-wg:br_h_to_2l2nu_emt` | `yr4` | `transcribed` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERN-2017-002-M (arXiv:1610.07922) Higgs -> 4 fermions (2l2nu, l=e,mu,tau) |

### `lhc-higgs-wg@interim-2024` (`LicenseRef-LHCHWG-Mixed`)

> Note: Marked `superseded_by = "lhc-higgs-wg@r5-2026 (LHCHWG Report 5, arXiv:2611.26281, production cross sections only)"` on `BundledPack` metadata (triggers `XS017` info lint for production cross-section use only; BR-only use is unaffected).

#### Sources & Per-Source Licensing

| Key | Kind | License | DOI | arXiv | Reference URL |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `LHCHWG:2024interim` | `report` | `CC-BY-4.0` | — | `arXiv:2402.09955` | https://arxiv.org/abs/2402.09955 |
| `LHCHWG:Run3TWiki` | `twiki` | `LicenseRef-LHCHWG-TWiki` | — | — | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/LHCHWG136TeV |
| `LHCHXSWG:2016yr4` | `report` | `CC-BY-4.0` | `10.23731/CYRM-2017-002` | `arXiv:1610.07922` | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/CERNYellowReportPageAt13TeV |

#### Cross-Section Processes (12)

| Process | `sqrt(s)` [TeV] | Order | PDF Set | `m_top` [GeV] | CC | EW | Unit | Grid | Source | Provenance Table |
| :--- | ---: | :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `lhc-higgs-wg:ggf` | 13.6 | N3LO QCD + NLO EW (interim) | `PDF4LHC15_nnlo_30` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (39 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 1 (ggF) |
| `lhc-higgs-wg:vbf` | 13.6 | NNLO QCD (DIS) + NLO EW | `PDF4LHC15_nnlo_100` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 2 (VBF) |
| `lhc-higgs-wg:wh` | 13.6 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `included` | `incl:mult` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 3 (WH) |
| `lhc-higgs-wg:wph` | 13.6 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `excluded` | `incl:mult` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 3 (W+H) |
| `lhc-higgs-wg:wmh` | 13.6 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `excluded` | `incl:mult` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 3 (W-H) |
| `lhc-higgs-wg:zh` | 13.6 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 4 (ZH) |
| `lhc-higgs-wg:ggzh` | 13.6 | NLO+NLL QCD | `PDF4LHC15_nnlo_mc` | 172.5 | `self` | `none` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:Run3TWiki` | LHCHWG136TeV TWiki gg -> ZH 13.6 TeV breakdown table |
| `lhc-higgs-wg:tth` | 13.6 | NLO QCD + NLO EW | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `self` | `incl:add` | `pb` | 1D `m_h` (4 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 5 (ttH) |
| `lhc-higgs-wg:th_tchan` | 13.6 | NLO QCD (5FS) | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `included` | `none` | `pb` | 1D `m_h` (4 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 6 (tH t-channel) |
| `lhc-higgs-wg:th_schan` | 13.6 | NLO QCD (5FS) | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `included` | `none` | `pb` | 1D `m_h` (4 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 7 (tH s-channel) |
| `lhc-higgs-wg:twh` | 13.6 | NLO QCD (DR2) | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `included` | `none` | `pb` | 1D `m_h` (1 node) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 8 (tHW DR2) |
| `lhc-higgs-wg:bbh` | 13.6 | NNLO 5FS + NLO 4FS (Santander) | `PDF4LHC15_nnlo_100` | 172.5 | `self` | `none` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 9 (bbH Santander) |

### `lhc-higgs-wg@r5-2026` (`CC-BY-4.0`)

#### Sources & Per-Source Licensing

| Key | Kind | License | DOI | arXiv | Reference URL |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `LHCHWG:2026r5` | `report` | `CC-BY-4.0` | — | `arXiv:2611.26281` | https://arxiv.org/abs/2611.26281 |

#### Cross-Section Processes (30)

| Process | `sqrt(s)` [TeV] | Order | PDF Set | `m_top` [GeV] | CC | EW | Unit | Grid | Source | Provenance Table |
| :--- | ---: | :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `lhc-higgs-wg:ggf` | 13.0 | N3LO QCD + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 14 (ggH 13 TeV) |
| `lhc-higgs-wg:ggf` | 13.6 | N3LO QCD + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 15 (ggH 13.6 TeV) |
| `lhc-higgs-wg:ggf` | 14.0 | N3LO QCD + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 16 (ggH 14 TeV) |
| `lhc-higgs-wg:vbf` | 13.0 | N3LO QCD (DIS) + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `incl:mult` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 19 (VBF 13 TeV) |
| `lhc-higgs-wg:vbf` | 13.6 | N3LO QCD (DIS) + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `incl:mult` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 20 (VBF 13.6 TeV) |
| `lhc-higgs-wg:vbf` | 14.0 | N3LO QCD (DIS) + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `incl:mult` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 21 (VBF 14 TeV) |
| `lhc-higgs-wg:wph` | 13.0 | NNLO QCD + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `excluded` | `incl:mult` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 24 (W+H 13 TeV) |
| `lhc-higgs-wg:wph` | 13.6 | NNLO QCD + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `excluded` | `incl:mult` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 25 (W+H 13.6 TeV) |
| `lhc-higgs-wg:wph` | 14.0 | NNLO QCD + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `excluded` | `incl:mult` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 26 (W+H 14 TeV) |
| `lhc-higgs-wg:wmh` | 13.0 | NNLO QCD + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `excluded` | `incl:mult` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 29 (W-H 13 TeV) |
| `lhc-higgs-wg:wmh` | 13.6 | NNLO QCD + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `excluded` | `incl:mult` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 30 (W-H 13.6 TeV) |
| `lhc-higgs-wg:wmh` | 14.0 | NNLO QCD + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `excluded` | `incl:mult` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 31 (W-H 14 TeV) |
| `lhc-higgs-wg:zh` | 13.0 | NNLO QCD + NLO EW + NLO ggZH | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `incl:mult` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 34 (ZH inclusive 13 TeV) |
| `lhc-higgs-wg:zh` | 13.6 | NNLO QCD + NLO EW + NLO ggZH | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `incl:mult` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 35 (ZH inclusive 13.6 TeV) |
| `lhc-higgs-wg:zh` | 14.0 | NNLO QCD + NLO EW + NLO ggZH | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `incl:mult` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 36 (ZH inclusive 14 TeV) |
| `lhc-higgs-wg:tth` | 13.0 | NNLO+NNLL QCD + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `incl:add` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 57 (ttH 13 TeV) |
| `lhc-higgs-wg:tth` | 13.6 | NNLO+NNLL QCD + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `incl:add` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 58 (ttH 13.6 TeV) |
| `lhc-higgs-wg:tth` | 14.0 | NNLO+NNLL QCD + NLO EW | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `incl:add` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 59 (ttH 14 TeV) |
| `lhc-higgs-wg:th_tchan` | 13.0 | NLO QCD (5FS) | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 60 (tH t-channel 13 TeV) |
| `lhc-higgs-wg:th_tchan` | 13.6 | NLO QCD (5FS) | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 61 (tH t-channel 13.6 TeV) |
| `lhc-higgs-wg:th_tchan` | 14.0 | NLO QCD (5FS) | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 62 (tH t-channel 14 TeV) |
| `lhc-higgs-wg:th_schan` | 13.0 | NLO QCD (5FS) | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 69 (tH s-channel 13 TeV) |
| `lhc-higgs-wg:th_schan` | 13.6 | NLO QCD (5FS) | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 70 (tH s-channel 13.6 TeV) |
| `lhc-higgs-wg:th_schan` | 14.0 | NLO QCD (5FS) | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 71 (tH s-channel 14 TeV) |
| `lhc-higgs-wg:twh` | 13.0 | NLO QCD (DR2) | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 78 (tWH DR2 13 TeV) |
| `lhc-higgs-wg:twh` | 13.6 | NLO QCD (DR2) | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 79 (tWH DR2 13.6 TeV) |
| `lhc-higgs-wg:twh` | 14.0 | NLO QCD (DR2) | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `fb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 80 (tWH DR2 14 TeV) |
| `lhc-higgs-wg:bbh` | 13.0 | NNLO 5FS + NLO 4FS (matched) | `PDF4LHC15_nnlo_mc` | 172.5 | `self` | `none` | `pb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 83 (bbH matched 13 TeV) |
| `lhc-higgs-wg:bbh` | 13.6 | NNLO 5FS + NLO 4FS (matched) | `PDF4LHC15_nnlo_mc` | 172.5 | `self` | `none` | `pb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 85 (bbH matched 13.6 TeV) |
| `lhc-higgs-wg:bbh` | 14.0 | NNLO 5FS + NLO 4FS (matched) | `PDF4LHC15_nnlo_mc` | 172.5 | `self` | `none` | `pb` | 1D `m_h` (14 nodes) | `LHCHWG:2026r5` | arXiv:2611.26281 Table 84 (bbH matched 14 TeV) |

## 4. Primary-Source Transcription & Audit Notes

- **LHCTopWG vs. Rare Top split (`lhc-top@2026.12` & `lhc-top-rare@2025.05`):** Harmonised PDF4LHC21 (`m_top = 172.5 GeV`) LHCTopWG processes (`ttbar`, `single_top_tchan`, `single_top_schan`, `single_top_tw`, `ttz`, `ttz_mt_scan`) live in `lhc-top@2026.12` (`LicenseRef-LHCTopWG-Mixed`). Single-top cross sections are sourced directly to `ATL-PHYS-PUB-2025-035` (CDS 2942746, `CC-BY-4.0`, Tables 24/25, 38/39, 52/53); `ttbar` and `ttz` cite their LHCTopWG TWiki tables (`LicenseRef-LHCTopWG-TWiki`) with theory papers (`Czakon:2013goa`, `Czakon:2011xx`, `Ball:2022hsh`, `Kulesza:2018tqz`) in `method_refs`. Synthetic `ttbar_mt_scan` was removed because its `171.5`/`173.5 GeV` points were not printed in a table. Paper-sourced rare top predictions (`ttw` from `Buonocore:2023ljm` / `arXiv:2306.16311` Table I and `tttt` from `vanBeekveld:2025ghw` / `arXiv:2505.10381` Table 1) live in `lhc-top-rare@2025.05` (`CC-BY-4.0`).
- **`ttbar` total uncertainty composition (`lhc-top@2026.12:ttbar`):** Default quadrature total combines `scale`, `pdf_alphas`, and `+/-1 GeV m_top` (`+4.5/-5.2%` vs. `+3.5/-4.4%` without `m_top`).
- **LHCHWG Report 5 (`lhc-higgs-wg@r5-2026`, `CC-BY-4.0`):** All 10 primary inclusive Standard Model Higgs production modes (`ggf`, `vbf`, `wph`, `wmh`, `zh`, `tth`, `th_tchan`, `th_schan`, `twh`, `bbh`) at `13.0`, `13.6`, and `14.0` TeV (30 tables × 14 official mass nodes in `m_H ∈ [120, 130]` GeV including `125.00`, `125.09`, and `125.38` GeV) are transcribed verbatim from the `CC-BY-4.0` `arXiv:2611.26281` (`LHCHWG-2026-005`) LaTeX tables and cross-checked against the LHCHWG reference CSV. `ggf` (`pb`, Tables 14–16) uses `PDF4LHC21_40` with QED DGLAP evolution shift and `total_rule = "given"` with `thu` and `pdf_th` sharing `higgs_ggf_thu` (matching the printed `sqrt((delta_theory + delta_PDF-TH)^2 + delta_PDF^2 + delta_alphas^2)` formula within `<= 0.012%`). PDF correlation tags are split cleanly into `pdf_Higgs_gg` (`ggf`, `bbh`), `pdf_Higgs_qqbar` (`vbf`, `wph`, `wmh`, `zh`), and `pdf_Higgs_ttH` (`tth`, `th_tchan`, `th_schan`, `twh`). `bbh` (`pb`, Tables 83, 85, 84) uses re-evolved `PDF4LHC15_nnlo_mc` sets with explicit `m_b` (`higgs_bbh_mb`) uncertainty and linearly interpolated 13.6 TeV Table 85.
- **LHCHWG `ggF` `thu` column (`lhc-higgs-wg@{yr4,interim-2024}:ggf`):** Renamed from `scale` to `thu` (`higgs_ggf_thu`) because the tabulated `+4.6/-6.7%` band is the flat 100% $\Delta\text{TH}$ theory interval (scale + truncation + quark-mass + EW effects), distinct from the published Gaussian `±3.9%` pure QCD scale uncertainty.
- **LHCHWG `ZH`/`ggZH` overlap guard & `ttH` additive EW (`lhc-higgs-wg@{yr4,interim-2024,r5-2026}`):** Inclusive `zh` declares `includes = ["subprocess:lhc-higgs-wg:ggzh"]` so binding both inclusive `zh` and `ggzh` in one analysis scope automatically triggers `XS014 DATASET_OVERLAP_DOUBLE_COUNT`. `tth` declares `ew = "included:additive"`.
- **LHCHWG YR4 two-body BR total uncertainty prescription (`lhc-higgs-wg@yr4`):** Per CERN Yellow Report 4 (`arXiv:1610.07922`), parametric uncertainties (`PU(m_q)` and `PU(alpha_s)`) combine in quadrature and are added **linearly** to `THU` (`total = THU + sqrt(PU(m_q)^2 + PU(alpha_s)^2)`). All 7 two-body Higgs BR tables store exact YR4 `total_down`/`total_up` under `total_rule = "given"` while retaining `thu`, `pu_mq`, and `pu_alphas` columns for provenance breakdown.
- **LHCHWG YR4 four-lepton BR (`lhc-higgs-wg@yr4`):** Direct extraction from CERN YR4 gives `BR(H -> 4e) = 3.280e-5`, `BR(H -> 2e2mu) = 5.947e-5`, and `BR(H -> 4l, l=e,mu) = 1.251e-4` at `m_H = 125.09 GeV` (`2 * 3.280e-5 + 5.947e-5 = 1.2507e-4`).
- **PDG 2026 branching ratios & derived convenience sums (`pdg-br@2026`):** `z_to_nunu` carries the exact PDG uncertainty `0.00055` (`(20.000 +/- 0.055)%`). Convenience sums (`w_to_lnu`, `z_to_emu`, `z_to_ll`, `tau_to_lnunu`, `tau_to_hadnu`) are explicitly marked `origin.kind = "derived"` and `derived = true` in `golden_br.toml`, and algebraically recomputed during verification. The SM assumption `t_to_wq = 1.0` was dropped; `t_to_wb = 0.957 +/- 0.034` carries an explicit locator warning that it is the PDG ratio `Gamma(W b) / Gamma(W q)`, not an absolute branching fraction.

## 5. Draft 2020-12 JSON Schemas

`schemas/` ships six canonically sorted Draft 2020-12 JSON Schemas generated and verified by `cargo run --locked --offline -p xtask -- generate-schemas --check`:

| Schema File | Format Tag | Scope |
| :--- | :--- | :--- |
| `schemas/xsec-pack-0.schema.json` | `xsec-pack/0` | Immutable physics cross-section and branching-ratio pack manifests (strict `deny_unknown_fields` + `x-*` extensions, `[origin]` provenance, per-source licensing). |
| `schemas/xsec-analysis-0.schema.json` | `xsec-analysis/0` | Declarative analysis manifests (`xsec.toml`) with lint overrides (`XS001`..`XS025`, including `XS025` / `EDITION_AUTO_RESOLVED`), routing, families, compare-and-swap overrides, and inline suppressions. |
| `schemas/xsec-lock-0.schema.json` | `xsec-lock/0` | Deterministic canonical SHA-256 lockfiles containing pinned pack digests, exact nodes, deferred off-node brackets/recipes, sources, and suppressed lints. |
| `schemas/xsec-export-0.schema.json` | `xsec-export/0` | Flat resolved cross-section export tables for downstream analysis frameworks. |
| `schemas/xsec-ledger-0.schema.json` | `xsec-ledger/0` | Dual-shape (`oneOf`) schema covering both declarative normalization ledger input manifests (`LedgerManifest`) and compiled SHA-256-pinned normalization ledgers (`NormLedger` with `LumiWeight`, `sum_gen_weights_sq`, `mc_stat_yield`, `mc_stat_rel`, `input_digest`, `total_mc_stat_yield`, `YieldShift`, `CorrelatedYieldShift`, and `SuppressedLint`). |
| `schemas/xsec-reweight-0.schema.json` | `xsec-reweight/0` | Cryptographically pinned (`plan_sha256`) lock-to-lock and ledger-to-ledger reweight plans with `old_name` for `MatchMode::Dataset` alias renames, `ReskimReason` (including `input_digest_changed`), and self-verifying `Derivation` trees. |

## 6. Public Verification & Credibility Test Suites

In addition to unit tests and `phase0_invariants.rs`, `crates/hep-xsec/tests/` ships eight standalone public audit suites readable and runnable by any physicist or Analysis Review Committee (ARC) referee:

| Test Suite | Audit Coverage |
| :--- | :--- |
| `public_provenance_audit.rs` | Honest per-pack/per-source SPDX licenses, parseable LaTeX-clean BibTeX, explicit `pdf`/`m_top` inputs, 100% `[origin]`/`symbol` coverage, 1-to-1 bit-exact (`to_bits()`) golden central + uncertainty matching, Analysis Note LaTeX `\caption` SHA-256 stamping, override & suppressed-lint footnotes, 1-to-1 `\cite{...}` <-> `.bib` resolution, and clean JSON/CSV exports. |
| `public_explain_provenance.rs` | Provenance and derivation verification (Phases 1 & 2): 100% bundled source/locator/printed-digit audit, self-checking `Derivation::recompute_value()` bit-identity across scalar, exact-node, off-node, `BR^2`, override, generator-anchored, and `Derivation::Sum` (`sum_processes`) samples, explicit PCHIP Fritsch–Carlson cubic Hermite slope/formula rendering, standalone lock `explain` without a registry, honest missing-locator reporting (zero fabrication), `pdflatex`-safe LaTeX & appendix blocks, and canonical text snapshots. |
| `public_physics_verification.rs` | PDG W/Z/tau/`ttbar` BR closure & `+4.7%` LO `1/9` vs. `0.1086` bias proof, LHCHWG `W+H + W-H = WH` correlated linear scale sums, `~+10%` Pauli identical-fermion interference in `H -> 4e` vs `H -> 2e2mu`, YR4 smoothness/monotonicity & strict `m_h` enforcement, colored + EWKino PCHIP accuracy (`< 1%`), N-D `OutOfSupport` guards, and full importer round-trips (`pmg`, `genxsec`, `xsdb`, `susy-wg`). |
| `public_bug_regressions.rs` | Hall-of-Fame LHC bug regression gallery: `1000x` HT-binned typos (`check_table_str` + `XS008`/`XS011`/`XS013`), `1,647x` missing Higgs BRs, `2x–10x` matched LHE `XSECUP` (`XS009`), double-counting matrix (`XS003`), stale/unused overrides (`XS006`/`XS007`), campaign prefix collisions, mixed PDF/`m_top` (`XS016`), asymmetric HH `lnN` non-symmetrization, canonical hash & `must_reskim`, plus `XS012`/`XS014` (`zh`+`ggzh` overlap)/`XS017`/`XS018`/`XS019`. |
| `public_ledger_reweight.rs` | Normalization ledger (`xsec-ledger/0`) & safe reweighting (`xsec-reweight/0`) audit: exact yield closure (`sum_s w_lumi * sum_gen_weights == total_expected_yield`), `sum_gen_weights_sq` / `mc_stat_yield` / `mc_stat_rel` / `total_mc_stat_yield` and `explain_mc_stat`, negative-weight trap guards (`XS020` default-deny & `XS021` default-warn), Cauchy–Schwarz `n_eff <= n_events_raw` and `SignedInterference` policy enforcement, cross-sample correlated yield propagation, lock-digest/tamper verification, `input_digest` smart reweighting (`InputDigestChanged` hard block vs. safe `sum_gen_weights` fix), `MatchMode::Dataset` alias-rename pairing, and dual-registry `explain` trees. |
| `public_ecosystem_exports.rs` | Ecosystem exporter & LaTeX Phase-2 audit: pure-Rust `correctionlib` schema v2 (`CorrectionSet`) JSON round-trips for locks, ledgers (with optional `mc_stat_rel`), and reweight plans, multi-era `hep-combine` / CMS Combine / `pyhf` datacards (`--era-bins`, `--process-map`, `--nuisance-only`, `CmsRun3`/`Lhchwg` presets, `--rename-nuisance`, plus env-gated live `hep-combine`/`hep-fig` consumer validation), `hep-fig` `curve1d` theory-band JSON specs, PDG Rule-354 LaTeX rounding + `--provenance-appendix` `\cite{...}` consistency, and off-node `audit` table resolution. |
| `public_adversarial_inputs.rs` | Hostile and malformed inputs: randomly damaged locks, ledgers, plans, manifests, CSV, JSON, SUSY-WG, XSDB, PMG, and GenXSecAnalyzer files never panic, any single changed value of a sealed document is detected, duplicate / `NaN` / infinite grid nodes and scattered N-D points are refused, PCHIP agrees with SciPy to `1e-12`, correlated shifts of opposite sign cancel, unit conversions report overflow and underflow, and the CLI refuses impossible arguments. |
| `public_repo_hygiene.rs` | Full official `LICENSES/` + `NOTICE` primary working-group attributions, `< 1.5 MB` uncompressed data cap, zero internal strings or private emails across public assets and all 6 JSON schemas, `#![forbid(unsafe_code)]` with zero `unsafe` constructs across all Rust crates, and zero `std::fs`/`SystemTime`/`std::net` in `hep-xsec` core library modules (including `ledger`, `reweight`, and all exporters). |

## 7. Independent Verification Commands

Any physicist or Analysis Review Committee (ARC) referee can independently reproduce every check with pinned `Cargo.lock` dependencies (run `cargo fetch --locked` once on a fresh clone if you want to pass `--offline` afterwards):

```bash
# 0. (Optional, once on a fresh clone) Pre-populate Cargo's cache for air-gapped runs:
cargo fetch --locked

# 1. Inspect tool build provenance, mounted packs, and per-pack SHA-256 digests:
hep-xsec about

# 2. Audit the complete mathematical derivation tree of any process, BR, lockfile, or ledger:
hep-xsec explain lhc-top:ttbar --sqrt-s 13.6
hep-xsec explain pdg-br:w_to_lnu
hep-xsec explain xsec.lock.json --all

# 3. Run all 8 flagship public verification & credibility suites (under 1 s):
cargo test --locked -p hep-xsec --test 'public_*'

# 4. Verify per-source licenses, BibTeX LaTeX hygiene, derived BR recomputation,
#    1-to-1 golden central + uncertainty digits, and < 1.5 MB uncompressed budget:
cargo run --locked -p xtask -- verify-packs

# 5. Verify all 6 Draft 2020-12 JSON Schemas in schemas/ match the codebase:
cargo run --locked -p xtask -- generate-schemas --check

# 6. Regenerate this verification & provenance report:
cargo run --locked -p xtask -- verification-report

# 7. Run the complete workspace test suite (unit tests, Phase-0 invariants,
#    all 8 public audit suites, xtask checks, and runnable Rust doctests):
cargo test --locked --workspace --all-targets
cargo test --locked --doc --workspace

# 8. Verify canonical lock & ledger determinism even under serde_json/preserve_order:
cargo test --locked -p hep-xsec --features test-preserve-order

# 9. Verify pure wasm32 library compatibility, formatting, and zero clippy warnings:
cargo build --locked -p hep-xsec --no-default-features --target wasm32-unknown-unknown
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
```
