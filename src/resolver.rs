//! Lookups, the delegation walk and the DNSSEC chain of trust, all over a
//! [`Transport`].
//!
//! Browsers cannot send UDP to root or authoritative servers, so the walk asks
//! a DoH resolver about each zone cut instead: for every ancestor of the name it
//! asks for NS records (a zone cut has its own NS RRset), then the DS RRset at
//! the parent and the zone's DNSKEY RRset. Queries set CD (checking disabled)
//! so the resolver hands back data even where its own validation fails, and
//! wiredig checks every signature itself.

use serde::Serialize;

use crate::dnssec::{self, ROOT_ANCHORS};
use crate::doh::Transport;
use crate::name::Name;
use crate::types::{self, rtype};
use crate::view::{Exchange, PacketView, RecordView};
use crate::wire::{Message, RData, Record};
use crate::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    /// Every link from the root trust anchor down verified.
    Secure,
    /// The chain proves nothing because a parent has no DS for this zone.
    Insecure,
    /// A signature or digest that should have matched did not.
    Bogus,
    /// Data needed to decide was missing (for example a failed query).
    Indeterminate,
}

#[derive(Clone, Debug, Serialize)]
pub struct Check {
    /// `Some(true)` passed, `Some(false)` failed, `None` is a note.
    pub ok: Option<bool>,
    pub text: String,
}

impl Check {
    fn pass(text: impl Into<String>) -> Check {
        Check {
            ok: Some(true),
            text: text.into(),
        }
    }
    fn fail(text: impl Into<String>) -> Check {
        Check {
            ok: Some(false),
            text: text.into(),
        }
    }
    fn note(text: impl Into<String>) -> Check {
        Check {
            ok: None,
            text: text.into(),
        }
    }
}

/// One zone on the way from the root to the name.
#[derive(Clone, Debug, Serialize)]
pub struct ZoneStep {
    pub zone: String,
    pub nameservers: Vec<String>,
    pub ds: Vec<String>,
    pub keys: Vec<String>,
    pub security: Security,
    pub checks: Vec<Check>,
    pub exchanges: Vec<Exchange>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AnswerStep {
    pub rcode: String,
    pub records: Vec<RecordView>,
    pub security: Security,
    pub checks: Vec<Check>,
    pub exchanges: Vec<Exchange>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TraceResult {
    pub qname: String,
    pub qtype: String,
    pub zones: Vec<ZoneStep>,
    pub answer: AnswerStep,
}

#[derive(Clone, Debug, Serialize)]
pub struct LookupResult {
    pub qname: String,
    pub qtype: String,
    pub exchange: Exchange,
}

/// Sends one query and records the exchange. Returns the decoded response
/// if there was one.
pub async fn ask<T: Transport>(
    t: &T,
    name: &Name,
    qtype: u16,
    dnssec_ok: bool,
    checking_disabled: bool,
    purpose: String,
    log: &mut Vec<Exchange>,
) -> Option<Message> {
    let query = Message::query(name.clone(), qtype, dnssec_ok, checking_disabled).to_wire();
    let url = t.url_for(&query);
    let qview = PacketView::from_bytes(&query);
    match t.exchange(&query).await {
        Ok(reply) => {
            let rview = PacketView::from_bytes(&reply.bytes);
            let parsed = Message::from_wire(&reply.bytes).ok();
            log.push(Exchange {
                purpose,
                url,
                query: qview,
                error: rview.error.clone(),
                response: Some(rview),
                elapsed_ms: reply.elapsed_ms,
            });
            parsed
        }
        Err(e) => {
            log.push(Exchange {
                purpose,
                url,
                query: qview,
                response: None,
                error: Some(e.to_string()),
                elapsed_ms: None,
            });
            None
        }
    }
}

/// A single lookup: one query, one response.
pub async fn lookup<T: Transport>(
    t: &T,
    name: &Name,
    qtype: u16,
    dnssec_ok: bool,
) -> Result<LookupResult, Error> {
    let mut log = Vec::new();
    ask(
        t,
        name,
        qtype,
        dnssec_ok,
        false,
        format!("{} for {name}", types::type_name(qtype)),
        &mut log,
    )
    .await;
    Ok(LookupResult {
        qname: name.to_string(),
        qtype: types::type_name(qtype),
        exchange: log
            .pop()
            .ok_or_else(|| Error::new("no exchange recorded"))?,
    })
}

/// Validates a zone's DNSKEY RRset against the DS records that point at it.
/// Returns the zone's keys if they can be trusted.
fn validate_keys(
    zone: &Name,
    ds_set: &[RData],
    dnskeys: &[Record],
    dnskey_sigs: &[Record],
    now: u32,
    checks: &mut Vec<Check>,
) -> Option<Vec<Record>> {
    if dnskeys.is_empty() {
        checks.push(Check::fail(format!("{zone} returned no DNSKEY records")));
        return None;
    }
    let mut entry_keys = Vec::new();
    let mut usable_ds = 0;
    for ds in ds_set {
        let RData::Ds {
            key_tag,
            algorithm,
            digest_type,
            ..
        } = ds
        else {
            continue;
        };
        let supported_digest = matches!(digest_type, 1 | 2 | 4);
        let supported_alg = matches!(algorithm, 5 | 7 | 8 | 10 | 13 | 14 | 15);
        if !supported_digest || !supported_alg {
            checks.push(Check::note(format!(
                "Skipped {}: this digest or algorithm is not supported here",
                dnssec::describe_ds(ds)
            )));
            continue;
        }
        usable_ds += 1;
        match dnskeys
            .iter()
            .find(|k| dnssec::ds_matches(zone, ds, &k.rdata))
        {
            Some(k) => {
                checks.push(Check::pass(format!(
                    "DS {key_tag} matches {} ({} digest of the key)",
                    dnssec::describe_key(&k.rdata),
                    types::digest_name(*digest_type)
                )));
                entry_keys.push(k.clone());
            }
            None => checks.push(Check::note(format!(
                "DS {key_tag} has no matching DNSKEY in the zone (it may be for a key that is not published yet)"
            ))),
        }
    }
    if usable_ds == 0 {
        checks.push(Check::note(
            "No DS uses a supported algorithm, so the zone is treated as insecure",
        ));
        return None;
    }
    if entry_keys.is_empty() {
        checks.push(Check::fail("No DNSKEY matches any DS record"));
        return None;
    }
    let check = dnssec::verify_rrset(dnskeys, dnskey_sigs, &entry_keys, zone, now);
    if check.ok {
        checks.push(Check::pass(check.detail));
        Some(dnskeys.to_vec())
    } else {
        checks.push(Check::fail(format!(
            "DNSKEY RRset is not signed by a key the DS points to: {}",
            check.detail
        )));
        None
    }
}

fn names(records: &[Record]) -> Vec<String> {
    records.iter().map(|r| r.rdata.to_presentation()).collect()
}

/// Walks from the root to `qname`, following zone cuts and checking the DNSSEC
/// chain of trust at each one, then looks up `qname`/`qtype` and checks the
/// answer's signatures. `now` is the current Unix time in seconds.
pub async fn trace<T: Transport>(
    t: &T,
    qname: &Name,
    qtype: u16,
    now: u32,
) -> Result<TraceResult, Error> {
    let anchors: Vec<(String, RData)> = ROOT_ANCHORS
        .iter()
        .map(|a| (a.label.to_string(), a.as_ds()))
        .collect();
    trace_with_anchors(t, qname, qtype, now, &anchors).await
}

/// Like [`trace`], with your own root trust anchors as (label, DS) pairs.
pub async fn trace_with_anchors<T: Transport>(
    t: &T,
    qname: &Name,
    qtype: u16,
    now: u32,
    anchors: &[(String, RData)],
) -> Result<TraceResult, Error> {
    let mut zones: Vec<ZoneStep> = Vec::new();

    // The root zone, anchored by IANA's published key digests.
    let root = Name::root();
    let mut log = Vec::new();
    let mut checks = Vec::new();
    let ns_resp = ask(
        t,
        &root,
        rtype::NS,
        true,
        true,
        "NS for the root".into(),
        &mut log,
    )
    .await;
    let key_resp = ask(
        t,
        &root,
        rtype::DNSKEY,
        true,
        true,
        "DNSKEY for the root".into(),
        &mut log,
    )
    .await;
    let root_ns = ns_resp
        .as_ref()
        .map(|m| dnssec::rrset_of(&m.answers, &root, rtype::NS))
        .unwrap_or_default();
    checks.push(Check::note(format!(
        "Trust anchors: {}",
        anchors
            .iter()
            .map(|(label, ds)| match ds {
                RData::Ds { key_tag, .. } => format!("{label} (key {key_tag})"),
                _ => label.clone(),
            })
            .collect::<Vec<_>>()
            .join(", ")
    )));
    let anchor_ds: Vec<RData> = anchors.iter().map(|(_, ds)| ds.clone()).collect();
    let (root_keys_rr, root_sigs) = match &key_resp {
        Some(m) => (
            dnssec::rrset_of(&m.answers, &root, rtype::DNSKEY),
            dnssec::sigs_for(&m.answers, &root, rtype::DNSKEY),
        ),
        None => (vec![], vec![]),
    };
    let (mut security, mut keys) = if key_resp.is_none() {
        checks.push(Check::fail("Could not fetch the root DNSKEY RRset"));
        (Security::Indeterminate, vec![])
    } else {
        match validate_keys(
            &root,
            &anchor_ds,
            &root_keys_rr,
            &root_sigs,
            now,
            &mut checks,
        ) {
            Some(k) => (Security::Secure, k),
            None => (Security::Bogus, vec![]),
        }
    };
    zones.push(ZoneStep {
        zone: ".".into(),
        nameservers: names(&root_ns),
        ds: anchor_ds.iter().map(dnssec::describe_ds).collect(),
        keys: root_keys_rr
            .iter()
            .map(|k| dnssec::describe_key(&k.rdata))
            .collect(),
        security,
        checks,
        exchanges: log,
    });
    let mut zone = root;
    let mut answer_checks = Vec::new();

    for candidate in qname.ancestors_top_down() {
        let mut log = Vec::new();
        let Some(resp) = ask(
            t,
            &candidate,
            rtype::NS,
            true,
            true,
            format!("NS for {candidate} (is it a zone cut?)"),
            &mut log,
        )
        .await
        else {
            answer_checks.push(Check::fail(format!(
                "The NS query for {candidate} failed, so the walk stopped there"
            )));
            // Keep the failed exchange visible on the last zone.
            zones.last_mut().unwrap().exchanges.extend(log);
            break;
        };
        if resp.rcode() == 3 {
            answer_checks.push(Check::note(format!(
                "{candidate} does not exist (NXDOMAIN), so the walk stopped at {zone}"
            )));
            zones.last_mut().unwrap().exchanges.extend(log);
            break;
        }
        let ns = dnssec::rrset_of(&resp.answers, &candidate, rtype::NS);
        if ns.is_empty() {
            // Not a zone cut: the name lives inside the current zone.
            zones.last_mut().unwrap().exchanges.extend(log);
            continue;
        }

        let mut checks = Vec::new();
        let ds_resp = ask(
            t,
            &candidate,
            rtype::DS,
            true,
            true,
            format!("DS for {candidate} (from the {zone} zone)"),
            &mut log,
        )
        .await;
        let ds_rr = ds_resp
            .as_ref()
            .map(|m| dnssec::rrset_of(&m.answers, &candidate, rtype::DS))
            .unwrap_or_default();
        let ds_sigs = ds_resp
            .as_ref()
            .map(|m| dnssec::sigs_for(&m.answers, &candidate, rtype::DS))
            .unwrap_or_default();
        let key_resp = ask(
            t,
            &candidate,
            rtype::DNSKEY,
            true,
            true,
            format!("DNSKEY for {candidate}"),
            &mut log,
        )
        .await;
        let key_rr = key_resp
            .as_ref()
            .map(|m| dnssec::rrset_of(&m.answers, &candidate, rtype::DNSKEY))
            .unwrap_or_default();
        let key_sigs = key_resp
            .as_ref()
            .map(|m| dnssec::sigs_for(&m.answers, &candidate, rtype::DNSKEY))
            .unwrap_or_default();

        let parent_security = security;
        security = match parent_security {
            Security::Secure => {
                if ds_resp.is_none() {
                    checks.push(Check::fail(format!(
                        "Could not fetch the DS RRset for {candidate}"
                    )));
                    Security::Indeterminate
                } else if ds_rr.is_empty() {
                    checks.push(Check::note(format!(
                        "{zone} has no DS for {candidate}, so this is an unsigned delegation (wiredig does not yet check the NSEC/NSEC3 proof of that)"
                    )));
                    Security::Insecure
                } else {
                    let sig = dnssec::verify_rrset(&ds_rr, &ds_sigs, &keys, &zone, now);
                    if sig.ok {
                        checks.push(Check::pass(sig.detail));
                        let ds: Vec<RData> = ds_rr.iter().map(|r| r.rdata.clone()).collect();
                        match validate_keys(&candidate, &ds, &key_rr, &key_sigs, now, &mut checks) {
                            Some(k) => {
                                keys = k;
                                Security::Secure
                            }
                            None if checks.last().map(|c| c.ok.is_none()).unwrap_or(false) => {
                                Security::Insecure
                            }
                            None => Security::Bogus,
                        }
                    } else {
                        checks.push(Check::fail(format!(
                            "DS RRset for {candidate} did not verify: {}",
                            sig.detail
                        )));
                        Security::Bogus
                    }
                }
            }
            other => {
                checks.push(Check::note(format!(
                    "Not checked, because the parent zone is {}",
                    format!("{other:?}").to_lowercase()
                )));
                other
            }
        };
        if security != Security::Secure {
            keys.clear();
        }
        zones.push(ZoneStep {
            zone: candidate.to_string(),
            nameservers: names(&ns),
            ds: ds_rr
                .iter()
                .map(|r| dnssec::describe_ds(&r.rdata))
                .collect(),
            keys: key_rr
                .iter()
                .map(|k| dnssec::describe_key(&k.rdata))
                .collect(),
            security,
            checks,
            exchanges: log,
        });
        zone = candidate;
    }

    // The answer itself.
    let mut log = Vec::new();
    let resp = ask(
        t,
        qname,
        qtype,
        true,
        true,
        format!(
            "{} for {qname} (from the {zone} zone)",
            types::type_name(qtype)
        ),
        &mut log,
    )
    .await;
    let mut answer_security = security;
    let (rcode, records) = match &resp {
        Some(m) => (
            types::rcode_name(m.rcode()),
            m.answers
                .iter()
                .filter(|r| r.rtype != rtype::RRSIG)
                .map(RecordView::from)
                .collect(),
        ),
        None => ("no response".to_string(), vec![]),
    };
    if let Some(m) = &resp {
        // Group the answer into RRsets and check each one.
        let mut seen: Vec<(Name, u16)> = Vec::new();
        for r in m.answers.iter().filter(|r| r.rtype != rtype::RRSIG) {
            if seen.iter().any(|(n, t)| *n == r.name && *t == r.rtype) {
                continue;
            }
            seen.push((r.name.clone(), r.rtype));
            let set = dnssec::rrset_of(&m.answers, &r.name, r.rtype);
            let sigs = dnssec::sigs_for(&m.answers, &r.name, r.rtype);
            let label = format!("{} {}", r.name, types::type_name(r.rtype));
            if security != Security::Secure {
                continue;
            }
            let signer = sigs.iter().find_map(|s| match &s.rdata {
                RData::Rrsig { signer, .. } => Some(signer.clone()),
                _ => None,
            });
            match signer {
                Some(s) if s != zone => {
                    answer_checks.push(Check::note(format!(
                        "{label} is signed by {s}, outside the walked chain, so it was not checked"
                    )));
                }
                _ => {
                    let c = dnssec::verify_rrset(&set, &sigs, &keys, &zone, now);
                    if c.ok {
                        answer_checks.push(Check::pass(c.detail));
                    } else {
                        answer_checks.push(Check::fail(format!("{label}: {}", c.detail)));
                        answer_security = Security::Bogus;
                    }
                }
            }
        }
        if m.answers.is_empty() && security == Security::Secure {
            answer_checks.push(Check::note(format!(
                "{} with no records; wiredig does not yet check the NSEC/NSEC3 proof of that",
                types::rcode_name(m.rcode())
            )));
            answer_security = Security::Indeterminate;
        }
    } else {
        answer_checks.push(Check::fail("The final query got no response"));
        answer_security = Security::Indeterminate;
    }

    Ok(TraceResult {
        qname: qname.to_string(),
        qtype: types::type_name(qtype),
        zones,
        answer: AnswerStep {
            rcode,
            records,
            security: answer_security,
            checks: answer_checks,
            exchanges: log,
        },
    })
}
