"""Risk aware response decision engine.

It balances threat severity, detection confidence, blast radius and resource
criticality against estimated disruption. It prefers the least disruptive
action that is expected to be effective. Effectiveness values are priors set per
rule (see detection/rules.py). They are not measured outcomes.
"""
from __future__ import annotations

from ..analytics.graph import SEVERITY_WEIGHT
from ..schemas.events import SEVERITY_ORDER

LEVELS = ["observe", "alert", "contain", "recover"]
THRESHOLDS = {"alert": 0.35, "contain": 0.55, "recover": 0.75}
MIN_CONFIDENCE_TO_ACT = 0.5
REQUIRED_EFFECTIVENESS = {"contain": 0.55, "recover": 0.85}
W = {"severity": 0.35, "confidence": 0.25, "blast_radius": 0.25, "criticality": 0.15}


MEASURED_WEIGHT = 0.5  # share of the simulated value when a candidate was scored on a cloned cluster


def decide(detections: list[dict], blast: dict, candidates: dict[str, float], disruption: dict[str, float],
           feasible: dict[str, str | None], autonomy_blocked: list[str], target: dict, measured: dict | None = None) -> dict:
    """candidates: playbook -> assumed effectiveness. feasible: playbook -> reason it cannot run (None if it can)."""
    sev = max((SEVERITY_WEIGHT[d["severity"]] for d in detections), default=0.2)
    conf = max((d["confidence"] for d in detections), default=0.0)
    risk = blast.get("risk", {})
    blast_v = risk.get("score", 0) / 100
    crit = next((c["value"] for c in risk.get("components", []) if c["name"] == "criticality"), 0.3)
    comps = [
        {"name": "severity", "value": round(sev, 3), "weight": W["severity"], "reason": f"highest detection severity maps to {sev:.2f}"},
        {"name": "confidence", "value": round(conf, 3), "weight": W["confidence"], "reason": "highest detection confidence (heuristic, not a probability)"},
        {"name": "blast_radius", "value": round(blast_v, 3), "weight": W["blast_radius"], "reason": f"risk score {risk.get('score', 0)} ({risk.get('band', 'n/a')})"},
        {"name": "criticality", "value": round(crit, 3), "weight": W["criticality"], "reason": "criticality of the affected resource"},
    ]
    threat = round(sum(c["value"] * c["weight"] for c in comps), 3)
    level = "observe"
    for lv in ("alert", "contain", "recover"):
        if threat >= THRESHOLDS[lv]:
            level = lv
    notes: list[str] = []
    capped_by = list(autonomy_blocked)
    if level in ("contain", "recover") and conf < MIN_CONFIDENCE_TO_ACT:
        level = "alert"
        capped_by.append(f"confidence {conf:.2f} below action floor {MIN_CONFIDENCE_TO_ACT}")
    if level in ("contain", "recover") and autonomy_blocked:
        notes.append("autonomous action blocked, escalating to a human")
        level = "alert"

    disruption_weight = round(0.6 - 0.3 * threat, 3)
    ranked = []
    measured = measured or {}
    for name, prior in candidates.items():
        d = disruption.get(name, 0.5)
        eff = prior
        m = measured.get(name)
        if m:
            eff = round((1 - MEASURED_WEIGHT) * prior + MEASURED_WEIGHT * m["effectiveness"], 3)
            d = (1 - MEASURED_WEIGHT) * d + MEASURED_WEIGHT * m["downtime_cost"]
        reason = feasible.get(name)
        ranked.append({"playbook": name, "effectiveness": eff, "prior_effectiveness": prior, "measured": m, "disruption": round(d, 2),
                       "utility": round(eff - disruption_weight * d, 3), "feasible": reason is None, "infeasible_reason": reason})
    ranked.sort(key=lambda r: -r["utility"])

    chosen: list[str] = []
    required = REQUIRED_EFFECTIVENESS.get(level)
    if level in ("contain", "recover"):
        usable = [r for r in ranked if r["feasible"]]
        pick = None
        if level == "recover":
            ok = [r for r in usable if r["playbook"] == "replace_workload" and r["effectiveness"] >= required]
            pick = ok[0] if ok else None
            if pick is None:
                level = "contain"
                required = REQUIRED_EFFECTIVENESS["contain"]
                notes.append("recovery not available or not effective enough, falling back to containment")
        if pick is None:
            ok = [r for r in usable if r["playbook"] != "replace_workload" and r["effectiveness"] >= required]
            pick = ok[0] if ok else (usable[0] if usable else None)
        if pick:
            chosen = [pick["playbook"]]
        else:
            level = "alert"
            notes.append("no feasible response candidate")

    for r in ranked:
        if r["playbook"] in chosen:
            r["outcome"] = "selected"
        elif not r["feasible"]:
            r["outcome"] = f"rejected: {r['infeasible_reason']}"
        elif required and r["effectiveness"] < required:
            r["outcome"] = f"rejected: assumed effectiveness {r['effectiveness']} below required {required}"
        elif chosen and r["playbook"] == "replace_workload" and level == "contain":
            r["outcome"] = "rejected: rebuild is reserved for the recover level"
        elif chosen:
            r["outcome"] = "rejected: lower utility (effectiveness minus weighted disruption)"
        else:
            r["outcome"] = "not needed at this level"

    explanation = [
        f"{len(detections)} detection(s) correlated: " + "; ".join(sorted({d['rule_name'] for d in detections})),
        f"threat score {threat} = " + " + ".join(f"{c['name']} {c['value']}x{c['weight']}" for c in comps),
        f"response level '{level}' (alert>={THRESHOLDS['alert']}, contain>={THRESHOLDS['contain']}, recover>={THRESHOLDS['recover']})",
    ]
    if measured:
        explanation.append(f"{len(measured)} candidate(s) were simulated on a cloned cluster and blended with the priors at weight {MEASURED_WEIGHT}")
    if chosen:
        explanation.append(f"selected {chosen[0]}: best utility among feasible candidates with effectiveness >= {required}")
    explanation += [f"capped: {c}" for c in capped_by] + notes
    return {"level": level, "threat_score": threat, "components": comps, "playbooks": chosen, "target": target,
            "required_effectiveness": required, "disruption_weight": disruption_weight, "alternatives": ranked,
            "capped_by": capped_by, "explanation": explanation}
