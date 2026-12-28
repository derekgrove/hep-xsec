//! In-memory registry of mounted packs: edition-aware lookup and self-verifying explanations.

use std::collections::{BTreeMap, BTreeSet};

use super::parse_pinned_ref;
use crate::error::{Result, XsecError};
use crate::pack::{Pack, SupersessionScope};
use crate::process::{BranchingRatio, EvalResult, Process, SourceEntry, SqrtSGeV};
use crate::provenance::{Derivation, EntryOrigin, ExplainReport, UncDerivation};

/// `(pack id, edition)`.
type PackKey = (String, String);
/// A pack and the index of one of its entries.
type EntryRef = (PackKey, usize);
/// Editions allowed for each pinned pack; packs that are not listed are unrestricted.
type EditionPins = BTreeMap<String, BTreeSet<String>>;

pub(crate) fn is_edition_allowed(pins: Option<&EditionPins>, pack_id: &str, edition: &str) -> bool {
    pins.and_then(|pins| pins.get(pack_id))
        .is_none_or(|editions| editions.contains(edition))
}

/// In-memory registry of mounted `xsec-pack/0` packs with strict alias-uniqueness enforcement.
#[derive(Debug, Clone, Default)]
pub struct PackRegistry {
    packs: BTreeMap<PackKey, Pack>,
    /// Canonical process ID, then `sqrt_s` in GeV.
    process_index: BTreeMap<String, BTreeMap<u32, Vec<EntryRef>>>,
    /// Alias, then `sqrt_s` in GeV, to the canonical IDs it may stand for.
    alias_index: BTreeMap<String, BTreeMap<u32, Vec<String>>>,
    br_index: BTreeMap<String, Vec<EntryRef>>,
}

impl PackRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mount a validated `Pack` into the registry, checking for alias collisions across packs.
    pub fn mount(&mut self, pack: Pack) -> Result<()> {
        let pack_key = (pack.id.clone(), pack.edition.clone());
        if self.packs.contains_key(&pack_key) {
            return Err(XsecError::pack(
                &format!("{}@{}", pack.id, pack.edition),
                "pack edition already mounted",
            ));
        }

        for (idx, process) in pack.processes.iter().enumerate() {
            let id = process.id.to_string();
            let energy = process.sqrt_s.gev();
            for alias in &process.aliases {
                let at_energy = self.alias_index.entry(alias.clone()).or_default();
                let ids = at_energy.entry(energy).or_default();
                if !ids.contains(&id) {
                    ids.push(id.clone());
                }
            }
            let at_energy = self.process_index.entry(id).or_default();
            at_energy
                .entry(energy)
                .or_default()
                .push((pack_key.clone(), idx));
        }
        for (idx, br) in pack.branching_ratios.iter().enumerate() {
            self.br_index
                .entry(br.id.to_string())
                .or_default()
                .push((pack_key.clone(), idx));
        }

        self.packs.insert(pack_key, pack);
        Ok(())
    }

    /// Verify that no alias resolves to more than one process at the same center-of-mass energy.
    pub fn check_alias_uniqueness(&self) -> Result<()> {
        self.alias_index
            .iter()
            .flat_map(|(alias, at_energy)| at_energy.values().map(move |ids| (alias, ids)))
            .try_for_each(|(alias, ids)| unique_alias(alias, ids).map(|_| ()))
    }

    pub fn mounted_packs(&self) -> impl Iterator<Item = &Pack> {
        self.packs.values()
    }

    /// Look up an exact mounted pack edition by `(id, edition)`.
    pub fn get_pack(&self, id: &str, edition: &str) -> Option<&Pack> {
        self.packs.get(&(id.to_string(), edition.to_string()))
    }

    /// Attach or update structured supersession metadata on an already-mounted pack
    /// strictly outside its `content_sha256`.
    pub fn set_supersession(
        &mut self,
        pack_id: &str,
        edition: &str,
        superseded_by: impl Into<String>,
        scope: SupersessionScope,
    ) -> Result<()> {
        let key = (pack_id.to_string(), edition.to_string());
        let pack = self.packs.get_mut(&key).ok_or_else(|| {
            XsecError::pack(
                &format!("{pack_id}@{edition}"),
                "cannot set supersession on unmounted pack edition",
            )
        })?;
        pack.superseded_by = Some(superseded_by.into());
        pack.supersession_scope = scope;
        Ok(())
    }

    /// Resolve a process with auto-resolution diagnostics listing any superseded editions
    /// filtered out during unpinned disambiguation.
    pub fn resolve_process_detailed(
        &self,
        query: &str,
        sqrt_s: SqrtSGeV,
        pinned: Option<&BTreeMap<String, BTreeSet<String>>>,
    ) -> Result<(&Pack, &Process, Vec<String>)> {
        let energy = sqrt_s.gev();
        let unknown = || XsecError::UnknownProcess {
            query: query.to_string(),
            sqrt_s_gev: energy,
        };

        if let Some((pack_id, edition, slug)) = parse_pinned_ref(query) {
            let pack = self.get_pack(pack_id, edition).ok_or_else(unknown)?;
            let process = pack.find_process(slug, energy).ok_or_else(unknown)?;
            return Ok((pack, process, Vec::new()));
        }

        if let Some(entries) = self.process_index.get(query).and_then(|e| e.get(&energy)) {
            return select_edition(
                query,
                self.allowed_entries(entries, pinned, |pack| &pack.processes),
                |process| &process.id.slug,
                |pack, process| pack.is_process_superseded(&process.id.slug, sqrt_s),
            )?
            .ok_or_else(unknown);
        }

        // An ambiguous alias is ALWAYS a hard error listing its candidates.
        let aliased = self.alias_index.get(query).and_then(|e| e.get(&energy));
        let id = unique_alias(query, aliased.ok_or_else(unknown)?)?;
        self.resolve_process_detailed(id, sqrt_s, pinned)
    }

    /// Resolve a process by pinned ID (`pack@edition:slug`), canonical ID (`pack:slug`),
    /// or unique namespaced alias at `sqrt_s`, optionally restricting editions via `pinned`.
    pub fn resolve_process_scoped(
        &self,
        query: &str,
        sqrt_s: SqrtSGeV,
        pinned: Option<&BTreeMap<String, BTreeSet<String>>>,
    ) -> Result<(&Pack, &Process)> {
        let (pack, process, _) = self.resolve_process_detailed(query, sqrt_s, pinned)?;
        Ok((pack, process))
    }

    /// Resolve a process by pinned ID (`pack@edition:slug`), canonical ID (`pack:slug`), or unique alias at `sqrt_s`.
    pub fn resolve_process(&self, query: &str, sqrt_s: SqrtSGeV) -> Result<(&Pack, &Process)> {
        self.resolve_process_scoped(query, sqrt_s, None)
    }

    pub fn lookup(
        &self,
        query: &str,
        sqrt_s: SqrtSGeV,
        params: &BTreeMap<String, f64>,
    ) -> Result<LookupOutcome<'_>> {
        let (pack, process, auto_resolved_from) =
            self.resolve_process_detailed(query, sqrt_s, None)?;
        let mut eval = process.evaluate(params)?;
        self.expand_process(pack, process, params, &mut eval.provenance);
        Ok(LookupOutcome {
            pack,
            process,
            eval,
            auto_resolved_from,
        })
    }

    /// Build a complete, self-verifying [`ExplainReport`] for a process lookup.
    pub fn explain_process(
        &self,
        query: &str,
        sqrt_s: SqrtSGeV,
        params: &BTreeMap<String, f64>,
    ) -> Result<ExplainReport> {
        self.lookup(query, sqrt_s, params)?.into_report()
    }

    /// Build a complete, self-verifying [`ExplainReport`] for a branching-ratio lookup.
    pub fn explain_br(&self, query: &str, params: &BTreeMap<String, f64>) -> Result<ExplainReport> {
        let (pack, br) = self.resolve_br(query)?;
        let (_, unc, _, mut provenance) = br.evaluate_with_provenance(params)?;
        self.expand_br(pack, br, params, &mut provenance);
        ExplainReport::from_derivation(
            pack.pinned_ref(&br.id.slug),
            None,
            provenance,
            Some(UncDerivation::from_theory_unc(&unc, Vec::new())?),
            keyed(pack.cited_sources(&br.source, &br.method_refs)),
            None,
            BTreeMap::new(),
        )
    }

    /// Resolve a branching ratio with auto-resolution diagnostics listing any superseded
    /// editions filtered out during unpinned disambiguation.
    pub fn resolve_br_detailed(
        &self,
        br_id: &str,
        pinned: Option<&BTreeMap<String, BTreeSet<String>>>,
    ) -> Result<(&Pack, &BranchingRatio, Vec<String>)> {
        let unknown = || XsecError::UnknownBranchingRatio {
            query: br_id.to_string(),
        };
        if let Some((pack_id, edition, slug)) = parse_pinned_ref(br_id) {
            let pack = self.get_pack(pack_id, edition).ok_or_else(unknown)?;
            let mut candidates = pack.branching_ratios.iter();
            let br = candidates
                .find(|br| br.id.slug == slug)
                .ok_or_else(unknown)?;
            return Ok((pack, br, Vec::new()));
        }
        let entries = self.br_index.get(br_id).ok_or_else(unknown)?;
        select_edition(
            br_id,
            self.allowed_entries(entries, pinned, |pack| &pack.branching_ratios),
            |br| &br.id.slug,
            |pack, br| pack.is_br_superseded(&br.id.slug),
        )?
        .ok_or_else(unknown)
    }

    /// Resolve a branching ratio by pinned ID (`pack@edition:slug`) or canonical ID (`pack:slug`),
    /// optionally restricting editions via `pinned`.
    pub fn resolve_br_scoped(
        &self,
        br_id: &str,
        pinned: Option<&BTreeMap<String, BTreeSet<String>>>,
    ) -> Result<(&Pack, &BranchingRatio)> {
        let (pack, br, _) = self.resolve_br_detailed(br_id, pinned)?;
        Ok((pack, br))
    }

    pub fn resolve_br(&self, br_id: &str) -> Result<(&Pack, &BranchingRatio)> {
        self.resolve_br_scoped(br_id, None)
    }

    fn allowed_entries<'a, T>(
        &'a self,
        entries: &[EntryRef],
        pins: Option<&EditionPins>,
        list: impl Fn(&'a Pack) -> &'a Vec<T>,
    ) -> Vec<(&'a Pack, &'a T)> {
        entries
            .iter()
            .filter(|((pack_id, edition), _)| is_edition_allowed(pins, pack_id, edition))
            .map(|(pack_key, idx)| {
                let pack = &self.packs[pack_key];
                (pack, &list(pack)[*idx])
            })
            .collect()
    }

    /// Attach the evaluated inputs of a pack-derived process to its derivation.
    pub(crate) fn expand_process(
        &self,
        pack: &Pack,
        process: &Process,
        params: &BTreeMap<String, f64>,
        derivation: &mut Derivation,
    ) {
        let scope = ExpansionScope {
            pack,
            sqrt_s: Some(process.sqrt_s),
            params,
            depth: 0,
        };
        self.expand_derived(process.origin.as_ref(), scope, derivation);
    }

    /// Attach the evaluated inputs of a pack-derived branching ratio to its derivation.
    pub(crate) fn expand_br(
        &self,
        pack: &Pack,
        br: &BranchingRatio,
        params: &BTreeMap<String, f64>,
        derivation: &mut Derivation,
    ) {
        let scope = ExpansionScope {
            pack,
            sqrt_s: None,
            params,
            depth: 0,
        };
        self.expand_derived(br.origin.as_ref(), scope, derivation);
    }

    fn expand_derived(
        &self,
        origin: Option<&EntryOrigin>,
        scope: ExpansionScope<'_>,
        derivation: &mut Derivation,
    ) {
        let Some(EntryOrigin::Derived {
            inputs: references, ..
        }) = origin
        else {
            return;
        };
        if scope.depth >= MAX_EXPANSION_DEPTH || references.is_empty() {
            return;
        }
        match derivation {
            Derivation::UnitConversion { inner, .. } => self.expand_derived(origin, scope, inner),
            Derivation::Derived { inputs, .. } if inputs.is_empty() => {
                let resolved: Option<Vec<_>> = references
                    .iter()
                    .map(|reference| self.resolve_derived_input(reference, scope))
                    .collect();
                *inputs = resolved.unwrap_or_default();
                // Keep the leaf unexpanded when its inputs do not reproduce the recorded value.
                if derivation.recompute_value().is_err() {
                    if let Derivation::Derived { inputs, .. } = derivation {
                        inputs.clear();
                    }
                }
            }
            _ => {}
        }
    }

    /// Evaluate one input of a derived entry, preferring the edition that declares it.
    fn resolve_derived_input(
        &self,
        reference: &str,
        scope: ExpansionScope<'_>,
    ) -> Option<Derivation> {
        let ExpansionScope {
            pack,
            sqrt_s,
            params,
            depth,
        } = scope;
        let same_edition =
            BTreeMap::from([(pack.id.clone(), BTreeSet::from([pack.edition.clone()]))]);

        let br = self
            .resolve_br_scoped(reference, Some(&same_edition))
            .or_else(|_| self.resolve_br(reference));
        if let Ok((pack, br)) = br {
            if let Ok((_, _, _, mut derivation)) = br.evaluate_with_provenance(params) {
                let scope = ExpansionScope {
                    pack,
                    sqrt_s: None,
                    params,
                    depth: depth + 1,
                };
                self.expand_derived(br.origin.as_ref(), scope, &mut derivation);
                return Some(derivation);
            }
        }

        let sqrt_s = sqrt_s?;
        let (pack, process) = self
            .resolve_process_scoped(reference, sqrt_s, Some(&same_edition))
            .or_else(|_| self.resolve_process(reference, sqrt_s))
            .ok()?;
        let mut derivation = process
            .evaluate(&process.select_params(params))
            .ok()?
            .provenance;
        let scope = ExpansionScope {
            pack,
            sqrt_s: Some(sqrt_s),
            params,
            depth: depth + 1,
        };
        self.expand_derived(process.origin.as_ref(), scope, &mut derivation);
        Some(derivation)
    }
}

/// Derived entries may refer to derived entries; stop well before a reference cycle can recurse away.
const MAX_EXPANSION_DEPTH: usize = 8;

/// Where the inputs of a derived entry are looked up, and at which coordinates.
#[derive(Clone, Copy)]
struct ExpansionScope<'a> {
    pack: &'a Pack,
    /// `None` for branching ratios, whose inputs can only be other branching ratios.
    sqrt_s: Option<SqrtSGeV>,
    params: &'a BTreeMap<String, f64>,
    depth: usize,
}

fn keyed<'a>(sources: impl Iterator<Item = &'a SourceEntry>) -> BTreeMap<String, SourceEntry> {
    sources.map(|s| (s.key.clone(), s.clone())).collect()
}

fn unique_alias<'a>(alias: &str, ids: &'a [String]) -> Result<&'a str> {
    match ids {
        [id] => Ok(id),
        _ => {
            let mut candidates = ids.to_vec();
            candidates.sort();
            Err(XsecError::AmbiguousAlias {
                alias: alias.to_string(),
                candidates,
            })
        }
    }
}

/// An entry, the pack it came from, and the sorted superseded editions passed over to reach it.
type Selected<'a, T> = (&'a Pack, &'a T, Vec<String>);

/// Pick the only entry, or the only one whose edition is not superseded.
fn select_edition<'a, T>(
    query: &str,
    entries: Vec<(&'a Pack, &'a T)>,
    slug: impl Fn(&T) -> &str,
    is_superseded: impl Fn(&Pack, &T) -> bool,
) -> Result<Option<Selected<'a, T>>> {
    match entries[..] {
        [] => return Ok(None),
        [(pack, entry)] => return Ok(Some((pack, entry, Vec::new()))),
        _ => {}
    }
    let sorted_refs = |entries: &[(&Pack, &T)]| {
        let mut refs: Vec<String> = entries
            .iter()
            .map(|(pack, entry)| pack.pinned_ref(slug(entry)))
            .collect();
        refs.sort();
        refs
    };
    let (superseded, current): (Vec<_>, Vec<_>) = entries
        .into_iter()
        .partition(|(pack, entry)| is_superseded(pack, entry));
    match current[..] {
        [(pack, entry)] => Ok(Some((pack, entry, sorted_refs(&superseded)))),
        [] => Err(XsecError::AmbiguousMatch {
            target: query.to_string(),
            candidates: sorted_refs(&superseded),
        }),
        _ => Err(XsecError::AmbiguousMatch {
            target: query.to_string(),
            candidates: sorted_refs(&current),
        }),
    }
}

/// Output of a direct process lookup against a `PackRegistry`.
#[derive(Debug, Clone)]
pub struct LookupOutcome<'a> {
    pub pack: &'a Pack,
    pub process: &'a Process,
    pub eval: EvalResult,
    /// Non-empty sorted list of superseded `"pack@edition:slug"` candidates filtered out
    /// when an unpinned lookup auto-resolved across multiple mounted editions.
    pub auto_resolved_from: Vec<String>,
}

impl LookupOutcome<'_> {
    /// The self-verifying report behind [`PackRegistry::explain_process`].
    ///
    /// Shared with the Python bindings; not part of the stable API.
    #[doc(hidden)]
    pub fn into_report(self) -> Result<ExplainReport> {
        let Self {
            pack,
            process,
            eval,
            ..
        } = self;
        ExplainReport::from_derivation(
            pack.pinned_ref(&process.id.slug),
            Some(process.sqrt_s.tev()),
            eval.provenance,
            Some(UncDerivation::from_theory_unc(&eval.unc, Vec::new())?),
            keyed(pack.cited_sources(&process.source, &process.method_refs)),
            None,
            BTreeMap::new(),
        )
    }
}
