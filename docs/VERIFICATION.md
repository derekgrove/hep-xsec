# hep-xsec Verification & Provenance Report

This document is generated deterministically by `cargo run --offline -p xtask -- verification-report`
from the curated, open-licensed (`CC-BY-4.0` / `CC0-1.0`) physics reference packs in
`crates/hep-xsec-data/` and their 1-to-1 value-as-printed provenance ledgers.

## 1. Bundled Pack Inventory

| Pack | Edition | License | Processes | Unique Slugs | BRs | CSV Tables | Uncompressed Bytes | Superseded By |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `pdg-br` | `2026` | `CC-BY-4.0` | 0 | 0 | 25 | 0 | 5899 | — |
| `lhc-top` | `2022.07` | `CC-BY-4.0` | 17 | 9 | 0 | 0 | 15727 | — |
| `lhc-higgs-wg` | `yr4` | `CC-BY-4.0` | 12 | 12 | 13 | 24 | 45709 | lhc-higgs-wg@r5-2026 |
| `lhc-higgs-wg` | `interim-2024` | `CC-BY-4.0` | 12 | 12 | 0 | 1 | 11618 | lhc-higgs-wg@r5-2026 |

- **Totals:** 4 bundled packs, 11 primary bibliographic sources, 41 process records, 38 branching ratios, 25 CSV tables.
- **Uncompressed footprint:** `packs/` = 78953 bytes, `provenance/` = 75095 bytes, **total = 154048 bytes (150.4 KB)** — well under the `1500000` byte (1.5 MB) cap.
- **Provenance ledger coverage:** **100% 1-to-1** across all 41 bundled processes (`golden_values.toml`: 97 `[[golden]]` + 12 `[[golden_param]]` exact-node checks) and all 38 bundled branching ratios (`golden_br.toml`: 77 `[[golden_br]]` exact checks).

## 2. Licensing & Primary-Source Policy

- Every bundled pack in `crates/hep-xsec-data` is strictly `CC-BY-4.0` or `CC0-1.0` and transcribed directly from primary open-access publications (PDG, CERN Yellow Report 4, LHCHWG-2024-001, and LHCTopWG / SCOAP3 primary papers).
- No third-party aggregate databases or copyleft/unlicensed repositories are vendored.
- Multi-point Higgs mass grids (`m_H in [120, 130] GeV`) and top-mass scans tabulate **only** published working-group knots with zero extrapolation beyond published bounds.
- Reproducible PDG branching-ratio subset extraction is documented in `xtask/scripts/extract_pdg_br.py` (supporting both the official `pdg` Python API and local CSV snapshots).

## 3. Per-Pack Verification & Primary Citations

### `pdg-br@2026` (`CC-BY-4.0`)

#### Primary Sources

| Key | DOI | arXiv | Reference URL |
| :--- | :--- | :--- | :--- |
| `PDG:2024` | `10.1103/PhysRevD.110.030001` | — | https://pdg.lbl.gov/ |
| `PDG:2026` | `10.1142/S0217751X26300115` | — | https://pdg.lbl.gov/ |

#### Branching Ratios (25)

| Branching Ratio | Tag | Kind / Nodes | Source | Provenance Table |
| :--- | :--- | :--- | :--- | :--- |
| `pdg-br:w_to_enu` | `pdg-2026` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (W -> e+ nu) |
| `pdg-br:w_to_munu` | `pdg-2026` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (W -> mu+ nu) |
| `pdg-br:w_to_taunu` | `pdg-2026` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (W -> tau+ nu) |
| `pdg-br:w_to_lnu_1f` | `pdg-2026` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (W -> l+ nu, single flavor average) |
| `pdg-br:w_to_lnu` | `pdg-2026` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (W -> l+ nu, 3-flavor sum 3 x 0.1086) |
| `pdg-br:w_to_qq` | `pdg-2026` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (W -> hadrons) |
| `pdg-br:z_to_ee` | `pdg-2026` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (Z -> e+ e-) |
| `pdg-br:z_to_mumu` | `pdg-2026` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (Z -> mu+ mu-) |
| `pdg-br:z_to_tautau` | `pdg-2026` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (Z -> tau+ tau-) |
| `pdg-br:z_to_emu` | `pdg-2026` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (Z -> ee + mumu sum) |
| `pdg-br:z_to_ll` | `pdg-2026` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (Z -> l+ l-, 3-flavor sum) |
| `pdg-br:z_to_nunu` | `pdg-2026` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (Z -> invisible) |
| `pdg-br:z_to_qq` | `pdg-2026` | scalar (1) | `PDG:2024` | Gauge and Higgs Bosons Summary Table (Z -> hadrons) |
| `pdg-br:t_to_wb` | `pdg-2026` | scalar (1) | `PDG:2026` | Quarks Summary Table p. 2 (Gamma(W b) / Gamma(W q)) |
| `pdg-br:t_to_wq` | `pdg-2026` | scalar (1) | `PDG:2026` | Quarks Summary Table p. 2 (SM unitarity t -> W q = 1) |
| `pdg-br:t_to_enub` | `pdg-2026` | scalar (1) | `PDG:2026` | Quarks Summary Table p. 2 (t -> e nu_e b) |
| `pdg-br:t_to_munub` | `pdg-2026` | scalar (1) | `PDG:2026` | Quarks Summary Table p. 2 (t -> mu nu_mu b) |
| `pdg-br:t_to_taunub` | `pdg-2026` | scalar (1) | `PDG:2026` | Quarks Summary Table p. 2 (t -> tau nu_tau b) |
| `pdg-br:t_to_qqb` | `pdg-2026` | scalar (1) | `PDG:2026` | Quarks Summary Table p. 2 (t -> q q' b) |
| `pdg-br:tau_to_enunu` | `pdg-2026` | scalar (1) | `PDG:2026` | Leptons Summary Table p. 3 (tau- -> e- nubar_e nu_tau) |
| `pdg-br:tau_to_mununu` | `pdg-2026` | scalar (1) | `PDG:2026` | Leptons Summary Table p. 3 (tau- -> mu- nubar_mu nu_tau) |
| `pdg-br:tau_to_lnunu` | `pdg-2026` | scalar (1) | `PDG:2026` | Leptons Summary Table p. 3 (tau -> e nu nubar + mu nu nubar) |
| `pdg-br:tau_to_hadnu` | `pdg-2026` | scalar (1) | `PDG:2026` | Leptons Summary Table p. 3 (tau -> hadrons + nu_tau = 1 - BR(leptonic)) |
| `pdg-br:tau_to_pinu` | `pdg-2026` | scalar (1) | `PDG:2026` | Leptons Summary Table p. 3 (tau- -> pi- nu_tau) |
| `pdg-br:tau_to_rhonu` | `pdg-2026` | scalar (1) | `PDG:2026` | Leptons Summary Table p. 3 (tau- -> pi- pi0 nu_tau) |

### `lhc-top@2022.07` (`CC-BY-4.0`)

#### Primary Sources

| Key | DOI | arXiv | Reference URL |
| :--- | :--- | :--- | :--- |
| `Buonocore:2023ljj` | `10.1103/PhysRevLett.131.231901` | `arXiv:2306.16311` | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/TopXRef |
| `Campbell:2020fhf` | `10.1007/JHEP02(2021)040` | `arXiv:2012.01574` | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/SingleTopNNLORef |
| `Czakon:2013goa` | `10.1103/PhysRevLett.110.252004` | `arXiv:1303.6254` | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/TtbarNNLO |
| `Kidonakis:2021vob` | `10.1007/JHEP05(2021)278` | `arXiv:2102.11300` | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/SingleTopNNLORef |
| `Kulesza:2018tqz` | `10.1140/epjc/s10052-019-6746-z` | `arXiv:1812.08622` | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/TopXRef |
| `Liu:2018gxa` | `10.1103/PhysRevD.98.071501` | `arXiv:1807.03835` | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/SingleTopNNLORef |
| `vanBeekveld:2025tttt` | `10.1007/JHEP10(2025)209` | `arXiv:2505.10381` | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/FourTopReferenceCrossSections |

#### Cross-Section Processes (17)

| Process | `sqrt(s)` [TeV] | Order | PDF Set | `m_top` [GeV] | CC | EW | Unit | Grid | Source | Provenance Table |
| :--- | ---: | :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `lhc-top:ttbar` | 13.0 | NNLO+NNLL | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | scalar (1) | `Czakon:2013goa` | LHCTopWG TtbarNNLO summary table (PDF4LHC21) |
| `lhc-top:ttbar` | 13.6 | NNLO+NNLL | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | scalar (1) | `Czakon:2013goa` | LHCTopWG TtbarNNLO summary table (PDF4LHC21) |
| `lhc-top:ttbar_mt_scan` | 13.0 | NNLO+NNLL | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | 1D `m_top` (3 nodes) | `Czakon:2013goa` | LHCTopWG TtbarNNLO m_t +/- 1 GeV variation (PDF4LHC21) |
| `lhc-top:ttbar_mt_scan` | 13.6 | NNLO+NNLL | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | 1D `m_top` (3 nodes) | `Czakon:2013goa` | LHCTopWG TtbarNNLO m_t +/- 1 GeV variation (PDF4LHC21) |
| `lhc-top:single_top_tchan` | 13.0 | NNLO QCD | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `pb` | scalar (1) | `Campbell:2020fhf` | LHCTopWG SingleTopNNLORef t-channel (t+tbar, MCFM NNLO, PDF4LHC21) |
| `lhc-top:single_top_tchan` | 13.6 | NNLO QCD | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `pb` | scalar (1) | `Campbell:2020fhf` | LHCTopWG SingleTopNNLORef t-channel (t+tbar, MCFM NNLO, PDF4LHC21) |
| `lhc-top:single_top_schan` | 13.0 | NNLO QCD | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `pb` | scalar (1) | `Liu:2018gxa` | LHCTopWG SingleTopNNLORef s-channel (t+tbar, NNLO, PDF4LHC21) |
| `lhc-top:single_top_schan` | 13.6 | NNLO QCD | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `pb` | scalar (1) | `Liu:2018gxa` | LHCTopWG SingleTopNNLORef s-channel (t+tbar, NNLO, PDF4LHC21) |
| `lhc-top:single_top_tw` | 13.0 | NLO+NNLL QCD | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `pb` | scalar (1) | `Kidonakis:2021vob` | LHCTopWG SingleTopNNLORef tW-channel (tW+tbarW, NLO+NNLL, PDF4LHC21) |
| `lhc-top:single_top_tw` | 13.6 | NLO+NNLL QCD | `PDF4LHC21_40_pdfas` | 172.5 | `included` | `none` | `pb` | scalar (1) | `Kidonakis:2021vob` | LHCTopWG SingleTopNNLORef tW-channel (tW+tbarW, NLO+NNLL, PDF4LHC21) |
| `lhc-top:ttz` | 13.0 | NLO+NNLL QCD | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | scalar (1) | `Kulesza:2018tqz` | LHCTopWG TopXRef ttZ NLO+NNLL (PDF4LHC21, mu_0=H_T/2, m_t=172.5 GeV) |
| `lhc-top:ttz` | 13.6 | NLO+NNLL QCD | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | scalar (1) | `Kulesza:2018tqz` | LHCTopWG TopXRef ttZ NLO+NNLL (PDF4LHC21, mu_0=H_T/2, m_t=172.5 GeV) |
| `lhc-top:ttz_mt_scan` | 13.0 | NLO+NNLL QCD | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | 1D `m_top` (3 nodes) | `Kulesza:2018tqz` | LHCTopWG TopXRef ttZ NLO+NNLL m_t scan (PDF4LHC21, mu_0=H_T/2) |
| `lhc-top:ttz_mt_scan` | 13.6 | NLO+NNLL QCD | `PDF4LHC21_40_pdfas` | 172.5 | `self` | `none` | `pb` | 1D `m_top` (3 nodes) | `Kulesza:2018tqz` | LHCTopWG TopXRef ttZ NLO+NNLL m_t scan (PDF4LHC21, mu_0=H_T/2) |
| `lhc-top:ttw` | 13.0 | NNLO QCD (approx) + NLO EW | `NNPDF3.1-luxqed` | 173.2 | `included` | `incl:add` | `fb` | scalar (1) | `Buonocore:2023ljj` | PRL 131 (2023) 231901 Table I (NNLO QCD + NLO EW, NNPDF3.1-luxqed, m_t=173.2 GeV) |
| `lhc-top:tttt` | 13.0 | NLO (QCD+EW) + NLL' | `LUXqed_plus_PDF4LHC15_nnlo_100` | 172.5 | `self` | `incl:add` | `fb` | scalar (1) | `vanBeekveld:2025tttt` | JHEP 10 (2025) 209 Table 1 (NLO(QCD+EW)+NLL', mu_0=Q/2) |
| `lhc-top:tttt` | 13.6 | NLO (QCD+EW) + NLL' | `LUXqed_plus_PDF4LHC15_nnlo_100` | 172.5 | `self` | `incl:add` | `fb` | scalar (1) | `vanBeekveld:2025tttt` | JHEP 10 (2025) 209 Table 1 (NLO(QCD+EW)+NLL', mu_0=Q/2) |

### `lhc-higgs-wg@yr4` (`CC-BY-4.0`)

> Note: Marked `superseded_by = "lhc-higgs-wg@r5-2026"` (triggers `XS017` info lint when newer edition overlays are available).

#### Primary Sources

| Key | DOI | arXiv | Reference URL |
| :--- | :--- | :--- | :--- |
| `LHCHXSWG:2016yr4` | `10.23731/CYRM-2017-002` | `arXiv:1610.07922` | https://twiki.cern.ch/twiki/bin/view/LHCPhysics/CERNYellowReportPageAt13TeV |

#### Cross-Section Processes (12)

| Process | `sqrt(s)` [TeV] | Order | PDF Set | `m_top` [GeV] | CC | EW | Unit | Grid | Source | Provenance Table |
| :--- | ---: | :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `lhc-higgs-wg:ggf` | 13.0 | N3LO QCD + NLO EW | `PDF4LHC15_nnlo_30` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageAt13TeV ggF N3LO table |
| `lhc-higgs-wg:vbf` | 13.0 | NNLO QCD (DIS) + NLO EW | `PDF4LHC15_nnlo_100` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageAt13TeV VBF table |
| `lhc-higgs-wg:wh` | 13.0 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `included` | `incl:mult` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageAt13TeV WH total table |
| `lhc-higgs-wg:wph` | 13.0 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `excluded` | `incl:mult` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageAt13TeV W+H table |
| `lhc-higgs-wg:wmh` | 13.0 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `excluded` | `incl:mult` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageAt13TeV W-H table |
| `lhc-higgs-wg:zh` | 13.0 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageAt13TeV ZH total table |
| `lhc-higgs-wg:ggzh` | 13.0 | NLO+NLL QCD | `PDF4LHC15_nnlo_mc` | 172.5 | `self` | `none` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageAt13TeV gg->ZH table |
| `lhc-higgs-wg:tth` | 13.0 | NLO QCD + NLO EW | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageAt13TeV ttH table |
| `lhc-higgs-wg:th_tchan` | 13.0 | NLO QCD (5FS) | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `included` | `none` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageAt13TeV tH t-channel table |
| `lhc-higgs-wg:th_schan` | 13.0 | NLO QCD (5FS) | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `included` | `none` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageAt13TeV tH s-channel table |
| `lhc-higgs-wg:twh` | 13.0 | NLO QCD (DR2) | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `included` | `none` | `pb` | 1D `m_h` (1 node) | `LHCHXSWG:2016yr4` | CERNYellowReportPageAt13TeV tH W-associated (DR2) table |
| `lhc-higgs-wg:bbh` | 13.0 | NNLO 5FS + NLO 4FS (Santander) | `PDF4LHC15_nnlo_100` | 172.5 | `self` | `none` | `pb` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageAt13TeV bbH (Santander matching) table |

#### Branching Ratios (13)

| Branching Ratio | Tag | Kind / Nodes | Source | Provenance Table |
| :--- | :--- | :--- | :--- | :--- |
| `lhc-higgs-wg:br_h_to_bb` | `yr4` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageBR Higgs -> 2 fermions (bb) |
| `lhc-higgs-wg:br_h_to_tautau` | `yr4` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageBR Higgs -> 2 fermions (tautau) |
| `lhc-higgs-wg:br_h_to_mumu` | `yr4` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageBR Higgs -> 2 fermions (mumu) |
| `lhc-higgs-wg:br_h_to_gamgam` | `yr4` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageBR Higgs -> 2 gauge bosons (gamgam) |
| `lhc-higgs-wg:br_h_to_zgam` | `yr4` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageBR Higgs -> 2 gauge bosons (Zgam) |
| `lhc-higgs-wg:br_h_to_ww` | `yr4` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageBR Higgs -> 2 gauge bosons (WW) |
| `lhc-higgs-wg:br_h_to_zz` | `yr4` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageBR Higgs -> 2 gauge bosons (ZZ) |
| `lhc-higgs-wg:br_h_to_4e` | `yr4` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageBR Higgs -> 4 fermions (4e) |
| `lhc-higgs-wg:br_h_to_2e2mu` | `yr4` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageBR Higgs -> 4 fermions (2e2mu) |
| `lhc-higgs-wg:br_h_to_4l` | `yr4` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageBR Higgs -> 4 fermions (4l, l=e,mu) |
| `lhc-higgs-wg:br_h_to_4l_emt` | `yr4` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageBR Higgs -> 4 fermions (4l, l=e,mu,tau) |
| `lhc-higgs-wg:br_h_to_2l2nu` | `yr4` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageBR Higgs -> 4 fermions (2l2nu, l=e,mu) |
| `lhc-higgs-wg:br_h_to_2l2nu_emt` | `yr4` | 1D `m_h` (38 nodes) | `LHCHXSWG:2016yr4` | CERNYellowReportPageBR Higgs -> 4 fermions (2l2nu, l=e,mu,tau) |

### `lhc-higgs-wg@interim-2024` (`CC-BY-4.0`)

> Note: Marked `superseded_by = "lhc-higgs-wg@r5-2026"` (triggers `XS017` info lint when newer edition overlays are available).

#### Primary Sources

| Key | DOI | arXiv | Reference URL |
| :--- | :--- | :--- | :--- |
| `LHCHWG:2024interim` | — | `arXiv:2402.09955` | — |

#### Cross-Section Processes (12)

| Process | `sqrt(s)` [TeV] | Order | PDF Set | `m_top` [GeV] | CC | EW | Unit | Grid | Source | Provenance Table |
| :--- | ---: | :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `lhc-higgs-wg:ggf` | 13.6 | N3LO QCD + NLO EW (interim) | `PDF4LHC15_nnlo_30` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (39 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 1 (ggF) |
| `lhc-higgs-wg:vbf` | 13.6 | NNLO QCD (DIS) + NLO EW | `PDF4LHC15_nnlo_100` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 2 (VBF) |
| `lhc-higgs-wg:wh` | 13.6 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `included` | `incl:mult` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 3 (WH) |
| `lhc-higgs-wg:wph` | 13.6 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `excluded` | `incl:mult` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 3 (W+H) |
| `lhc-higgs-wg:wmh` | 13.6 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `excluded` | `incl:mult` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 3 (W-H) |
| `lhc-higgs-wg:zh` | 13.6 | NNLO QCD + NLO EW | `PDF4LHC15_nnlo_mc` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 4 (ZH) |
| `lhc-higgs-wg:ggzh` | 13.6 | NLO+NLL QCD | `PDF4LHC15_nnlo_mc` | 172.5 | `self` | `none` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 4 (gg->ZH) |
| `lhc-higgs-wg:tth` | 13.6 | NLO QCD + NLO EW | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `self` | `incl:mult` | `pb` | 1D `m_h` (4 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 5 (ttH) |
| `lhc-higgs-wg:th_tchan` | 13.6 | NLO QCD (5FS) | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `included` | `none` | `pb` | 1D `m_h` (4 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 6 (tH t-channel) |
| `lhc-higgs-wg:th_schan` | 13.6 | NLO QCD (5FS) | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `included` | `none` | `pb` | 1D `m_h` (4 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 7 (tH s-channel) |
| `lhc-higgs-wg:twh` | 13.6 | NLO QCD (DR2) | `PDF4LHC15_nlo_30_pdfas` | 172.5 | `included` | `none` | `pb` | 1D `m_h` (1 node) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 8 (tHW DR2) |
| `lhc-higgs-wg:bbh` | 13.6 | NNLO 5FS + NLO 4FS (Santander) | `PDF4LHC15_nnlo_100` | 172.5 | `self` | `none` | `pb` | 1D `m_h` (3 nodes) | `LHCHWG:2024interim` | arXiv:2402.09955 Table 9 (bbH Santander) |

## 4. Primary-Source Transcription Notes

- **LHCHWG YR4 two-body BR total uncertainty prescription (`lhc-higgs-wg@yr4`):** Per CERN Yellow Report 4 (`arXiv:1610.07922`), parametric uncertainties (`PU(m_q)` and `PU(alpha_s)`) combine in quadrature and are added **linearly** to `THU` (`total = THU + sqrt(PU(m_q)^2 + PU(alpha_s)^2)`). All 7 two-body Higgs BR tables store exact YR4 `total_down`/`total_up` under `total_rule = "given"` while retaining `thu`, `pu_mq`, and `pu_alphas` columns for provenance breakdown (giving `-2.16/+2.18%` for `H -> ZZ` at `m_H = 125.00 GeV`, matching `H -> 4e`'s `2.18%`).
- **LHCHWG YR4 four-lepton BR (`lhc-higgs-wg@yr4`):** Direct extraction from the CERN YR4 branching-ratio tables (`CERNYellowReportPageBR`, `arXiv:1610.07922`) gives `BR(H -> 4e) = 3.280e-5`, `BR(H -> 2e2mu) = 5.947e-5`, and `BR(H -> 4l, l=e,mu) = 1.251e-4` at `m_H = 125.09 GeV` (`2 * 3.280e-5 + 5.947e-5 = 1.2507e-4`).
- **LHCHWG VH scale correlation tags (`lhc-higgs-wg@{yr4,interim-2024}`):** `wh`, `wph`, and `wmh` share `"higgs_wh_scale"` (so `W+H + W-H = WH` adds linearly), while inclusive `zh` uses `"higgs_zh_scale"` so loop-induced `gg -> ZH` scale variations do not correlate 100% with Drell-Yan `qq -> WH`.
- **PDG 2026 tau & top BRs (`pdg-br@2026`):** W and Z boson branching ratios remain unchanged from PDG 2024 (`Phys. Rev. D 110, 030001 (2024)`), while top quark and tau lepton branching ratios reflect the PDG 2026 summary tables (`Int. J. Mod. Phys. A 41, 2630011 (2026)`, including `tau -> e nu nubar = 0.1785 +/- 0.0004` and `tau -> mu nu nubar = 0.1737 +/- 0.0004`).
- **LHCTopWG single-top s-channel (`lhc-top@2022.07`):** Recorded to the full 3-decimal printed precision of `SingleTopNNLORef` (`11.073 pb` at 13 TeV; `11.778 pb` at 13.6 TeV).
- **LHCTopWG four-top (`lhc-top@2022.07:tttt`):** Adopts the LHCTopWG `FourTopReferenceCrossSections` recommendation from van Beekveld et al., `JHEP 10 (2025) 209` (`arXiv:2505.10381`, SCOAP3 `CC-BY-4.0`, Table 1, `mu_0 = Q/2`): `10.16 fb (+15.7% / -14.8%)` at 13 TeV and `12.00 fb (+15.8% / -14.9%)` at 13.6 TeV.
- **Mixed input-scheme testability (`XS016`) & `ttW` PDF uncertainty:** `lhc-top:ttw` explicitly records its published input scheme (`NNPDF3.1-luxqed`, `m_top = 173.2 GeV`, `arXiv:2306.16311` / `PRL 131 (2023) 231901`), including scale (`±6.7%`), two-loop approximation (`±1.8%`), and PDF (`±1.8%`, `nnpdf31_luxqed`) uncertainties, distinct from the `PDF4LHC21_40_pdfas` / `m_top = 172.5 GeV` scheme of `ttbar`, single-top, and `ttz`.

## 5. Public Verification & Credibility Test Suites

In addition to unit tests and `phase0_invariants.rs`, `crates/hep-xsec/tests/` ships four standalone public audit suites readable and runnable by any physicist or Analysis Review Committee (ARC) referee:

| Test Suite | Audit Coverage |
| :--- | :--- |
| `public_provenance_audit.rs` | 100% `CC-BY-4.0`/`CC0-1.0` licenses, parseable primary BibTeX + DOI/arXiv, explicit `pdf`/`m_top` inputs, 1-to-1 bit-exact (`to_bits()`) golden provenance matching, Analysis Note LaTeX `\caption` SHA-256 stamping, override & suppressed-lint footnotes, 1-to-1 `\cite{...}` <-> `.bib` resolution, and clean JSON/CSV exports. |
| `public_physics_verification.rs` | PDG W/Z/tau/`ttbar` BR closure & `+4.7%` LO `1/9` vs. `0.1086` bias proof, LHCHWG `W+H + W-H = WH` correlated linear scale sums, `~+10%` Pauli identical-fermion interference in `H -> 4e` vs `H -> 2e2mu`, YR4 smoothness/monotonicity & strict `m_h` enforcement, colored + EWKino PCHIP accuracy (`< 1%`), N-D `OutOfSupport` guards, and full importer round-trips (`pmg`, `genxsec`, `xsdb`, `susy-wg`). |
| `public_bug_regressions.rs` | Hall-of-Fame LHC bug regression gallery: `1000x` HT-binned typos (`check_table_str` + `XS008`/`XS011`/`XS013`), `1,647x` missing Higgs BRs, `2x–10x` matched LHE `XSECUP` (`XS009`), double-counting matrix (`XS003`), stale/unused overrides (`XS006`/`XS007`), campaign prefix collisions, mixed PDF/`m_top` (`XS016`), asymmetric HH `lnN` non-symmetrization, canonical hash & `must_reskim`, plus `XS012`/`XS014`/`XS017`/`XS018`. |
| `public_repo_hygiene.rs` | `LICENSES/` + `NOTICE` primary working-group attributions, `< 1.5 MB` uncompressed data cap, zero internal strings or private emails in public assets, `#![forbid(unsafe_code)]` with zero `unsafe` constructs across all Rust crates, and zero `std::fs`/`SystemTime`/`std::net` in `hep-xsec` library modules. |

## 6. Independent Verification Commands

Any physicist or Analysis Review Committee (ARC) referee can independently reproduce every check offline with zero network access:

```bash
# 1. Run the 4 flagship public verification & credibility suites (~0.1 s):
cargo test --offline -p hep-xsec --test 'public_*'

# 2. Verify SPDX licenses, BibTeX sources, alias uniqueness, 1-to-1 golden
#    bit-exact printed digits, and < 1.5 MB uncompressed data budget:
cargo run --offline -p xtask -- verify-packs

# 3. Verify Draft 2020-12 JSON Schemas in schemas/ match the codebase:
cargo run --offline -p xtask -- generate-schemas --check

# 4. Regenerate this verification & provenance report:
cargo run --offline -p xtask -- verification-report

# 5. Run the complete workspace test suite (unit tests, Phase-0 invariants,
#    all 4 public audit suites, xtask checks, and runnable Rust doctests):
cargo test --offline --workspace --all-targets
cargo test --offline --doc --workspace

# 6. Verify canonical lock determinism even under serde_json/preserve_order:
cargo test --offline -p hep-xsec --features test-preserve-order

# 7. Enforce formatting and zero compiler/clippy warnings:
cargo fmt --all -- --check
cargo clippy --offline --workspace --all-targets --all-features -- -D warnings
```
