/** Route metadata shared by the sidebar and the page headers. */
export const ROUTES = [
  { path: "/", label: "Overview", group: "Monitor" },
  { path: "/threats", label: "Live Threats", group: "Monitor" },
  { path: "/graph", label: "Attack Graph", group: "Monitor" },
  { path: "/incidents", label: "Incidents", group: "Respond" },
  { path: "/response", label: "Autonomous Response", group: "Respond" },
  { path: "/recovery", label: "Recovery Center", group: "Respond" },
  { path: "/explorer", label: "Cluster Explorer", group: "Posture" },
  { path: "/policies", label: "Security Policies", group: "Posture" },
  { path: "/twin", label: "Digital Twin", group: "Posture" },
  { path: "/simulator", label: "Attack Simulator", group: "Validate" },
  { path: "/integrations", label: "Integrations", group: "System" },
  { path: "/audit", label: "Audit Logs", group: "System" },
  { path: "/settings", label: "Settings", group: "System" },
] as const;

export function eyebrowFor(pathname: string): string | undefined {
  return ROUTES.find((r) => r.path === pathname)?.group;
}
