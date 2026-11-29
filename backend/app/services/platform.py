"""Platform orchestrator.

Wires ingestion, detection, correlation, blast radius analysis, the response
decision, playbook execution, recovery, credentials, policies and the digital
twin into one pipeline. All shared state lives here.
"""
from __future__ import annotations

import threading
import time
from statistics import mean

from ..analytics.graph import BlastRadiusAnalyzer, build_graph, to_cytoscape
from ..core.audit import AuditLog
from ..core.bus import EventBus
from ..core.config import Settings
from ..core.db import DocStore, init_db, make_engine
from ..core.errors import NotFound
from ..core.logging import get_logger
from ..core.util import new_id, now_iso, parse_ts
from ..detection.baseline import BaselineStore  # noqa: F401
from ..detection.engine import DetectionEngine
from ..identity.secrets import SecretService
from ..policies.engine import PolicyStore, RecommendationEngine, evaluate_rbac
from ..recovery.engine import RecoveryEngine
from ..recovery.trust import TrustedSpecStore
from ..response import scoring
from ..response.learner import PlaybookLearner
from ..response.decision import decide
from ..response.executor import ResponseExecutor
from ..response.playbooks import PLAYBOOKS, Ctx
from ..response.safety import KillSwitch, RemediationGate
from ..schemas.events import SEVERITY_ORDER, Detection, IngestResult, RuntimeEvent
from ..simulator.demo import APPROVED_REGISTRY, build_demo_cluster, build_secondary_cluster
from ..simulator.model import ClusterModel
from ..twin.engine import DigitalTwin

log = get_logger("platform")


class Platform:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.engine = make_engine(settings.database_url)
        init_db(self.engine)
        self.store = DocStore(self.engine)
        self.audit = AuditLog(self.engine)
        self.bus = EventBus()
        self.audit.subscribe(lambda rec: self.bus.publish("audit", {"seq": rec["seq"], "action": rec["action"], "resource": rec["resource"], "result": rec["result"]}))
        self.kill_switch = KillSwitch(settings.kill_switch)
        self.gate = RemediationGate(settings, self.kill_switch)
        self.autonomous = settings.autonomous_response
        self.lock = threading.RLock()
        self.analyzer = BlastRadiusAnalyzer()
        self.started_at = now_iso()
        self._init_state()
        if settings.mode == "real":
            self._init_real()
        elif settings.seed_demo_cluster:
            self.seed_demo()

    # ------------------------------------------------------------ state
    def _init_state(self) -> None:
        self.clusters: dict[str, ClusterModel] = {}
        self.trust = TrustedSpecStore()
        self.secrets = SecretService()
        self.twin = DigitalTwin()
        self.detection = DetectionEngine(self.settings.dedupe_window_seconds, resolve_app=self._resolve_app)
        self.recovery = RecoveryEngine(self.trust, self.secrets, self.audit, self.gate)
        self.executor = ResponseExecutor(self, self.audit, self.gate)
        self.policy_store = PolicyStore(self.audit)
        self.recs = RecommendationEngine(self.twin, self.audit, self.gate)
        # Learned knowledge is not incident state. It survives a reset.
        self.learner = getattr(self, "learner", None) or PlaybookLearner()
        self.last_evaluation: dict | None = None
        self.incidents: dict[str, dict] = {}
        self.counters = {"events": 0, "ingest_seconds": 0.0}
        self.baseline_snapshots: dict[str, str] = {}

    def reset(self, seed: bool = True) -> None:
        with self.lock:
            for kind in ("event", "detection", "incident", "response", "recovery"):
                self.store.clear_kind(kind)
            self._init_state()
            self.audit.append("system", "platform.reset", "platform", "ok", details={"seed": seed})
            if seed and self.settings.mode == "simulation":
                self.seed_demo()
            self.bus.publish("reset", {"at": now_iso()})

    def register_cluster(self, c: ClusterModel, learn: bool = True, approve_specs: bool = True) -> None:
        self.clusters[c.cluster_id] = c
        self.secrets.sync(c)
        if approve_specs:
            n = self.trust.register_from_cluster(c, approved_by="bootstrap")
            self.audit.append("system", "trust.register", c.cluster_id, "ok", details={"deployments": n, "note": "baseline captured at startup"})
        if learn:
            self.learn_baselines(c)
        snap = self.twin.snapshot(c, "baseline")
        self.baseline_snapshots[c.cluster_id] = snap["id"]

    def seed_demo(self) -> None:
        c1 = build_demo_cluster(self.settings.default_cluster_id)
        self.register_cluster(c1)
        c2 = build_secondary_cluster("cluster-02")
        self.register_cluster(c2)
        self.audit.append("system", "cluster.seed", self.settings.default_cluster_id, "ok", details={"clusters": list(self.clusters)})

    def _init_real(self) -> None:
        """Discover a real cluster read-only. Approved specs come only from the reviewed trusted specs file."""
        from ..integrations.kubernetes_real import RealCluster

        holder: dict = {}
        rc = RealCluster.from_kubeconfig(self.settings.default_cluster_id, self.settings.kubeconfig,
                                         guard=lambda ns, action: self.gate.check(holder["c"], ns, action))
        holder["c"] = rc
        rc.refresh()
        self.register_cluster(rc, learn=False, approve_specs=False)
        if self.settings.trusted_specs_file:
            n = self.trust.load_file(self.settings.trusted_specs_file)
            self.audit.append("system", "trust.load_file", rc.cluster_id, "ok", details={"specs": n})

    def learn_baselines(self, c: ClusterModel) -> None:
        """Feed baseline observations built from declared topology (no random data)."""
        for (ns, name), d in c.deployments.items():
            app = d.labels.get("app", name)
            for _ in range(3):
                self.detection.baselines.learn(c.cluster_id, ns, app, {"process": app})
            for dep in c.dependencies:
                if dep.src_namespace == ns and dep.src_app == app:
                    self.detection.baselines.learn(c.cluster_id, ns, app, {"dest": f"{dep.dst_service}.{dep.dst_namespace}.svc"})

    def cluster(self, cid: str) -> ClusterModel:
        c = self.clusters.get(cid)
        if not c:
            raise NotFound(f"cluster {cid} not found")
        return c

    def trusted_keys(self, c: ClusterModel) -> set:
        out = set()
        for (ns, name), d in c.deployments.items():
            s = self.trust.get(c.cluster_id, ns, name)
            if s and s["hash"] == d.template.spec_hash():
                out.add((ns, name))
        return out

    # ------------------------------------------------------------ helpers
    def _resolve_app(self, ev: RuntimeEvent) -> str:
        c = self.clusters.get(ev.cluster_id)
        if c and ev.pod:
            p = c.pods.get((ev.namespace, ev.pod))
            if p:
                return p.app
        return ev.pod.rsplit("-", 1)[0] if ev.pod else ""

    def _enrich(self, ev: RuntimeEvent) -> None:
        a = ev.attributes
        if ev.event_type == "network_connection" and a.get("dest_service") and "declared" not in a:
            app = self._resolve_app(ev)
            c = self.clusters.get(ev.cluster_id)
            if c:
                a["declared"] = any(d.src_namespace == ev.namespace and d.src_app == app and d.dst_namespace == a.get("dest_namespace")
                                    and d.dst_service == a["dest_service"] for d in c.dependencies)
                a["enriched"] = True

    def _persist(self, kind: str, id: str, payload: dict, cluster_id: str = "") -> None:
        self.store.put(kind, id, payload, cluster_id)

    # ------------------------------------------------------------ ingestion
    def ingest(self, raw: dict | RuntimeEvent, actor: str = "ingest") -> IngestResult:
        t0 = time.perf_counter()
        ev = raw if isinstance(raw, RuntimeEvent) else RuntimeEvent(**raw)
        with self.lock:
            if ev.cluster_id not in self.clusters:
                raise NotFound(f"cluster {ev.cluster_id} is not registered")
            ev.received_at = now_iso()
            self._enrich(ev)
            self.counters["events"] += 1
            self._persist("event", ev.event_id, ev.model_dump(), ev.cluster_id)
            res = self.detection.evaluate(ev)
            self.bus.publish("event", {"event_id": ev.event_id, "event_type": ev.event_type, "namespace": ev.namespace, "pod": ev.pod,
                                       "severity": ev.severity, "timestamp": ev.timestamp, "cluster_id": ev.cluster_id})
            incident_ids = []
            for d in res.updated:
                self._persist("detection", d.detection_id, d.model_dump(), d.cluster_id)
                inc = self.incidents.get(d.incident_id or "")
                if inc and SEVERITY_ORDER[d.severity] > SEVERITY_ORDER[inc["severity"]]:
                    inc["severity"] = d.severity
                    self._timeline(inc, "correlated", f"repeat activity raised severity to {d.severity} ({d.occurrences} occurrences)")
                    incident_ids.append(inc["incident_id"])
            for d in res.new:
                d.detect_latency_ms = d.detect_latency_ms or round((time.perf_counter() - t0) * 1000, 3)
                self._persist("detection", d.detection_id, d.model_dump(), d.cluster_id)
                self.audit.append("detection-engine", "detection.create", f"{d.cluster_id}/{d.namespace}/{d.pod}", "ok",
                                  details={"rule": d.rule_id, "severity": d.severity, "confidence": d.confidence, "event": d.event_id})
                self.bus.publish("detection", d.model_dump())
                inc = self._correlate(d)
                incident_ids.append(inc["incident_id"])
            for iid in set(incident_ids):
                self._process_incident(self.incidents[iid])
            self.counters["ingest_seconds"] += time.perf_counter() - t0
        return IngestResult(event_id=ev.event_id, accepted=True, detections=[d.detection_id for d in res.new],
                            suppressed=res.suppressed, incident_ids=sorted(set(incident_ids)), notes=res.notes + (["learned baseline"] if res.learned else []))

    # ------------------------------------------------------------ incidents
    @staticmethod
    def _workload_key(d: Detection) -> str:
        t = d.target
        if t.get("kind") == "secret":
            return f"{d.namespace}/secret:{t['name']}"
        if t.get("kind") == "deployment" and t.get("name"):
            return f"{d.namespace}/dep:{t['name']}"
        return f"{d.namespace}/{d.pod}"

    def _correlate(self, d: Detection) -> dict:
        key = (d.cluster_id, self._workload_key(d))
        now = parse_ts(d.created_at)
        for inc in self.incidents.values():
            if (inc["cluster_id"], inc["workload"]) == key and (now - parse_ts(inc["updated_at"])).total_seconds() <= self.settings.correlation_window_seconds:
                inc["detection_ids"].append(d.detection_id)
                inc["rules"] = sorted(set(inc["rules"]) | {d.rule_id})
                if SEVERITY_ORDER[d.severity] > SEVERITY_ORDER[inc["severity"]]:
                    inc["severity"] = d.severity
                inc["updated_at"] = now_iso()
                self._timeline(inc, "correlated", f"{d.rule_name} correlated with existing incident ({len(inc['detection_ids'])} detections)")
                d.incident_id = inc["incident_id"]
                self._persist("detection", d.detection_id, d.model_dump(), d.cluster_id)
                return inc
        iid = new_id("inc")
        inc = {
            "incident_id": iid, "cluster_id": d.cluster_id, "namespace": d.namespace, "workload": key[1], "target": d.target,
            "status": "open", "severity": d.severity, "detection_ids": [d.detection_id], "rules": [d.rule_id],
            "root_cause": "; ".join(d.reasons), "root_cause_rule": d.rule_name, "mitre": d.mitre,
            "created_at": now_iso(), "updated_at": now_iso(), "first_event_at": d.event_timestamp, "detected_at": d.created_at,
            "mttd_s": None, "mttr_s": None, "resolved_at": None, "blast_radius": None, "decision": None, "response_ids": [],
            "recovery_ids": [], "timeline": [], "affected_resources": [], "recommendation_ids": [],
        }
        try:
            inc["mttd_s"] = round(max(0.0, (parse_ts(d.created_at) - parse_ts(d.event_timestamp)).total_seconds()), 4)
        except ValueError:
            pass
        d.incident_id = iid
        self._persist("detection", d.detection_id, d.model_dump(), d.cluster_id)
        self.incidents[iid] = inc
        self._timeline(inc, "detect", f"{d.rule_name} (confidence {d.confidence}, severity {d.severity}) on {d.namespace}/{d.pod or d.target.get('name', '')}")
        self.audit.append("correlation", "incident.create", iid, "ok", details={"workload": key[1], "rule": d.rule_id})
        return inc

    def _timeline(self, inc: dict, phase: str, message: str) -> None:
        inc["timeline"].append({"ts": now_iso(), "phase": phase, "message": message})
        inc["updated_at"] = now_iso()

    def _save_incident(self, inc: dict) -> None:
        self._persist("incident", inc["incident_id"], inc, inc["cluster_id"])
        self.bus.publish("incident", {"incident_id": inc["incident_id"], "status": inc["status"], "severity": inc["severity"], "workload": inc["workload"]})

    def _process_incident(self, inc: dict) -> None:
        c = self.clusters[inc["cluster_id"]]
        dets = [self.detection.detections[i] for i in inc["detection_ids"]]
        dd = [d.model_dump() for d in dets]
        primary = max(dets, key=lambda d: (SEVERITY_ORDER[d.severity], d.confidence))
        target = dict(primary.target) or {"kind": "pod", "namespace": primary.namespace, "pod": primary.pod}
        if inc["status"] == "resolved" and target.get("kind") == "pod" and (target.get("namespace"), target.get("pod")) not in c.pods:
            self._timeline(inc, "correlated", "late detection on a workload that was already replaced, no further action needed")
            self._save_incident(inc)
            return
        if primary.category == "credential_exposure":
            try:
                self.secrets.mark_exposed(c, target["namespace"], target["name"], primary.reasons[0])
            except NotFound:
                pass

        # analysis
        g = build_graph(c)
        blast = self.analyzer.analyze(c, target, inc["severity"], g)
        inc["blast_radius_current"] = {"counts": blast["counts"], "risk": blast["risk"]["score"], "at": now_iso()}
        # Keep the pre-containment analysis. After quarantine the live graph shrinks and would hide the original exposure.
        prior = inc.get("blast_radius")
        if prior is None or blast["risk"]["score"] >= prior["risk"]["score"]:
            inc["blast_radius"] = blast
        else:
            blast = prior
        inc["affected_resources"] = sorted(set(blast["affected_workloads"]) | set(blast["reachable_secrets"]) | {blast["source_label"]})
        self._timeline(inc, "analysis", f"blast radius: {blast['counts']['workloads']} workloads, {blast['counts']['namespaces']} namespaces, "
                                        f"{blast['counts']['critical_assets']} critical assets, risk {blast['risk']['score']} ({blast['risk']['band']})")

        # decision inputs
        candidates: dict[str, float] = {}
        for d in dets:
            for name, eff in self.detection.candidates_for(d.rule_id):
                candidates[name] = max(candidates.get(name, 0), eff)
        feasible, disruption = {}, {}
        ctx = Ctx(c, target, self, inc["incident_id"])
        for name in candidates:
            pb = PLAYBOOKS[name]
            fails = pb.preconditions(ctx)
            if not fails and target.get("kind") == "deployment" and name == "quarantine_workload" and "suspend_deployment" in candidates:
                fails = ["target is a deployment level change, quarantining one pod would leave other replicas running"]
            feasible[name] = "; ".join(fails) if fails else None
            try:
                disruption[name] = pb.assess_risk(ctx)["estimated_disruption"] if not fails else pb.disruption
            except Exception:  # risk assessment must never block the decision
                disruption[name] = pb.disruption
        blocked = []
        if self.kill_switch.engaged:
            blocked.append("remediation kill switch is engaged")
        if not self.autonomous:
            blocked.append("autonomous response is disabled")
        ok, why = self.gate.allowed(c, target.get("namespace"), "respond")
        if not ok and "kill switch" not in why:
            blocked.append(why)
        measured: dict = {}
        if self.settings.simulate_playbooks and c.kind != "real":
            for name in candidates:
                if feasible[name] is None:
                    try:
                        m = scoring.simulate(c, name, target, set(self.settings.protected_namespaces))
                    except Exception:  # scoring is advisory and must never block a decision
                        log.exception("playbook scoring failed")
                        m = None
                    if m:
                        measured[name] = m
        decision = decide(dd, blast, candidates, disruption, feasible, blocked, target, measured)
        advice = self.learner.suggest(primary.category)
        if advice:
            decision["learner_advice"] = advice
            decision["explanation"].append(f"learner advice (advisory only): {advice['playbook']}")
        inc["decision"] = decision
        self._timeline(inc, "decision", f"level {decision['level']}, playbooks {decision['playbooks'] or 'none'} (threat {decision['threat_score']})")
        self.audit.append("decision-engine", "decision.make", inc["incident_id"], decision["level"],
                          details={"playbooks": decision["playbooks"], "threat": decision["threat_score"], "capped_by": decision["capped_by"]})
        self.bus.publish("decision", {"incident_id": inc["incident_id"], "level": decision["level"], "playbooks": decision["playbooks"]})

        # response
        if decision["level"] in ("contain", "recover") and decision["playbooks"]:
            for name in decision["playbooks"]:
                phase = "recovery" if name == "replace_workload" else "containment"
                self._timeline(inc, phase, f"executing {name}")
                rec = self.executor.execute(c, name, target, inc["incident_id"], [d.detection_id for d in dets], decision=decision)
                if rec["response_id"] not in inc["response_ids"]:
                    inc["response_ids"].append(rec["response_id"])
                self._persist("response", rec["response_id"], rec, c.cluster_id)
                if name == "replace_workload":
                    for r in self.recovery.list():
                        if r["incident_id"] == inc["incident_id"] and r["recovery_id"] not in inc["recovery_ids"]:
                            inc["recovery_ids"].append(r["recovery_id"])
                            self._persist("recovery", r["recovery_id"], r, c.cluster_id)
                self._timeline(inc, "validation" if rec["state"] == "succeeded" else phase,
                               f"{name} {rec['state']}" + (f": {rec['error']}" if rec.get("error") else ""))
                if rec["state"] == "succeeded":
                    inc["status"] = "resolved" if name in ("replace_workload", "rotate_credentials") else "contained"
                elif inc["status"] == "open":
                    inc["status"] = "response_failed"
                if rec["state"] == "succeeded" and name in ("replace_workload", "rotate_credentials"):
                    inc["resolved_at"] = now_iso()
                    inc["mttr_s"] = round((parse_ts(inc["resolved_at"]) - parse_ts(inc["detected_at"])).total_seconds(), 4)
                    self._timeline(inc, "resolved", "incident resolved and verified")
        else:
            inc["status"] = "alerted" if decision["level"] == "alert" else "observing"
        self._save_incident(inc)
        # policy recommendations are refreshed after each incident
        try:
            new = self.refresh_recommendations(c.cluster_id)
            inc["recommendation_ids"] = sorted(set(inc["recommendation_ids"]) | {r["id"] for r in new} |
                                               {r["id"] for r in self.recs.list() if set(r["sources"]) & set(inc["detection_ids"])})
            self._save_incident(inc)
        except Exception:
            log.exception("recommendation refresh failed")

    # ------------------------------------------------------------ recommendations
    def refresh_recommendations(self, cluster_id: str) -> list[dict]:
        c = self.cluster(cluster_id)
        dets = [d.model_dump() for d in self.detection.detections.values() if d.status == "open"]
        failed = [r for r in self.executor.list() if r["state"] in ("failed", "rolled_back") and r["cluster_id"] == cluster_id]
        new = self.recs.generate(c, dets, list(self.incidents.values()), failed, self.trusted_keys(c), set(self.settings.protected_namespaces))
        return new

    # ------------------------------------------------------------ metrics
    def metrics(self) -> dict:
        incs = list(self.incidents.values())
        responses = self.executor.list()
        finished = [r for r in responses if r["state"] in ("succeeded", "failed", "rolled_back")]
        recs = self.recovery.list()
        mttd = [i["mttd_s"] for i in incs if i["mttd_s"] is not None]
        mttr = [i["mttr_s"] for i in incs if i["mttr_s"] is not None]
        open_incs = [i for i in incs if i["status"] not in ("resolved",)]
        risk = max((i["blast_radius"]["risk"]["score"] for i in open_incs if i.get("blast_radius")), default=0.0)
        by_rule: dict[str, int] = {}
        for d in self.detection.detections.values():
            by_rule[d.rule_id] = by_rule.get(d.rule_id, 0) + 1
        by_sev: dict[str, int] = {}
        for d in self.detection.detections.values():
            by_sev[d.severity] = by_sev.get(d.severity, 0) + 1
        clusters = {cid: c.summary() for cid, c in self.clusters.items()}
        return {
            "mode": self.settings.mode, "events_ingested": self.counters["events"],
            "detections": len(self.detection.detections), "detections_by_rule": by_rule, "detections_by_severity": by_sev,
            "false_positives": sum(1 for d in self.detection.detections.values() if d.status == "false_positive"),
            "incidents_total": len(incs), "incidents_open": len(open_incs),
            "incidents_critical": sum(1 for i in open_incs if i["severity"] == "critical"),
            "incidents_resolved": sum(1 for i in incs if i["status"] == "resolved"),
            "active_threats": len(open_incs),
            "quarantined_workloads": sum(s["quarantined_pods"] for s in clusters.values()),
            "recoveries_total": len(recs), "recoveries_succeeded": sum(1 for r in recs if r["state"] == "succeeded"),
            "responses_total": len(responses),
            "response_success_rate": round(sum(1 for r in finished if r["state"] == "succeeded") / len(finished), 3) if finished else None,
            "mean_time_to_detect_s": round(mean(mttd), 4) if mttd else None,
            "mean_time_to_recover_s": round(mean(mttr), 4) if mttr else None,
            "current_risk_score": risk, "clusters": clusters, "kill_switch": self.kill_switch.engaged,
            "autonomous_response": self.autonomous, "audit_records": self.audit.count(),
            "detection_engine": self.detection.stats, "timing_note": "Timings are wall clock measurements of the in-process simulation.",
        }

    # ------------------------------------------------------------ views
    def graph(self, cluster_id: str, source: dict | None = None, incident_id: str | None = None, include_structural: bool = True) -> dict:
        c = self.cluster(cluster_id)
        g = build_graph(c)
        paths, affected, br = None, None, None
        if incident_id:
            inc = self.incidents.get(incident_id)
            if not inc:
                raise NotFound(f"incident {incident_id} not found")
            source = inc["target"]
        if source:
            br = self.analyzer.analyze(c, source, "high", g)
            paths = [p["nodes"] for p in br["attack_paths"]]
            affected = br["affected_workload_ids"] + br["critical_asset_ids"]
        out = to_cytoscape(g, paths, affected, include_structural)
        out["cluster_id"] = cluster_id
        out["blast_radius"] = br
        return out

    def rbac_findings(self, cluster_id: str) -> list[dict]:
        return evaluate_rbac(self.cluster(cluster_id))
