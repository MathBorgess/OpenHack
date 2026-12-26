import { MODEL_MAP_ROLES, type ModelMap, type ModelMapRole, type ModelPick } from "./pentest";

export const LIGHT_MODEL_ROLES: readonly ModelMapRole[] = ["recon", "finding_reporter", "osint_operator"];
export const STRONG_MODEL_ROLES: readonly ModelMapRole[] = [
  "planner", "soundwave", "exploit", "analyst", "reverser", "finding_verifier", "review", "poc", "worker",
];

export function usesModelMap(map: ModelMap | undefined, usdByProvider?: Record<string, number>): boolean {
  if (usdByProvider && Object.keys(usdByProvider).length) return true;
  if (!map || map.profile === "single") return !!(map?.fallback || (map?.roles && Object.keys(map.roles).length));
  return true;
}

export function roleForRequest(role?: string, specialist?: string): ModelMapRole {
  const candidate = (specialist || role || "worker").trim().toLowerCase();
  return (MODEL_MAP_ROLES as readonly string[]).includes(candidate) ? candidate as ModelMapRole : "worker";
}

export function pickForRole(map: ModelMap | undefined, fallbackDefault: ModelPick, role: ModelMapRole): ModelPick {
  return map?.roles?.[role] ?? fallbackDefault;
}

export function mappedPicks(map: ModelMap | undefined, fallbackDefault: ModelPick): ModelPick[] {
  const picks = [fallbackDefault];
  if (map?.fallback) picks.push(map.fallback);
  for (const role of MODEL_MAP_ROLES) {
    const pick = map?.roles?.[role];
    if (pick) picks.push(pick);
  }
  const seen = new Set<string>();
  return picks.filter(pick => {
    const key = `${pick.provider}\0${pick.name}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export const MODEL_JOB_GROUPS: { id: string; label: string; detail: string; roles: readonly ModelMapRole[] }[] = [
  { id: "planning", label: "Planning", detail: "Chooses what to test next and talks with the operator.", roles: ["planner", "soundwave"] },
  { id: "mapping", label: "Mapping", detail: "Finds pages, APIs, and public information.", roles: ["recon", "osint_operator"] },
  { id: "testing", label: "Testing", detail: "Tries the attacks and follows what they find.", roles: ["exploit", "analyst", "reverser", "worker"] },
  { id: "checking", label: "Checking", detail: "Confirms findings, writes the report, and proves them.", roles: ["finding_verifier", "finding_reporter", "review", "poc"] },
];

export const SPLIT_TASK_GROUPS: { id: "difficult" | "easy" | "unsafe"; label: string; detail: string; roles: readonly ModelMapRole[] }[] = [
  { id: "difficult", label: "Difficult tasks", detail: "Planning, analysis, and checking findings.", roles: ["planner", "soundwave", "analyst", "reverser", "finding_verifier", "review", "worker"] },
  { id: "easy", label: "Easy tasks", detail: "Mapping pages, public information, and writing the report.", roles: ["recon", "osint_operator", "finding_reporter"] },
  { id: "unsafe", label: "Unsafe tasks", detail: "Attacks and proofs that a model may refuse.", roles: ["exploit", "poc"] },
];

export type SplitTaskPicks = Record<(typeof SPLIT_TASK_GROUPS)[number]["id"], ModelPick>;

export function rolesFromSplit(picks: SplitTaskPicks): NonNullable<ModelMap["roles"]> {
  return Object.fromEntries(SPLIT_TASK_GROUPS.flatMap(group => group.roles.map(role => [role, picks[group.id]]))) as NonNullable<ModelMap["roles"]>;
}

export function splitFromRoles(roles: ModelMap["roles"] | undefined, fallbackDefault: ModelPick): SplitTaskPicks {
  const pick = (group: (typeof SPLIT_TASK_GROUPS)[number]) =>
    group.roles.map(role => roles?.[role]).find(Boolean) ?? fallbackDefault;
  return { difficult: pick(SPLIT_TASK_GROUPS[0]!), easy: pick(SPLIT_TASK_GROUPS[1]!), unsafe: pick(SPLIT_TASK_GROUPS[2]!) };
}

export function suggestSplit(defaultPick: ModelPick, choices: { ref: string; name?: string }[]): SplitTaskPicks {
  const other = otherPick(defaultPick, choices);
  const unsafe = choices.find(choice => choice.ref === "notholy" && choice.name);
  return {
    difficult: defaultPick,
    easy: other ?? defaultPick,
    unsafe: unsafe?.name ? { provider: unsafe.ref, name: unsafe.name } : other ?? defaultPick,
  };
}

export function otherPick(defaultPick: ModelPick, choices: { ref: string; name?: string }[]): ModelPick | undefined {
  const other = choices.find(choice => choice.ref !== defaultPick.provider && choice.name);
  return other?.name ? { provider: other.ref, name: other.name } : undefined;
}

export function listedPick(pick: ModelPick | undefined, options: { provider: string; name: string }[]): ModelPick | undefined {
  if (!pick) return undefined;
  if (options.some(option => option.provider === pick.provider && option.name === pick.name)) return pick;
  const sameProvider = options.find(option => option.provider === pick.provider);
  return sameProvider ? { provider: sameProvider.provider, name: sameProvider.name } : pick;
}

export function assistModelMap(
  profile: ModelMap["profile"],
  defaultPick: ModelPick,
  choices: { ref: string; name?: string }[],
  fallback?: ModelPick,
): ModelMap | undefined {
  if (profile === "single") return undefined;
  if (profile === "balanced") {
    return { profile, roles: rolesFromSplit(suggestSplit(defaultPick, choices)) };
  }
  if (profile === "permission") {
    return { profile, fallback: fallback ?? otherPick(defaultPick, choices) ?? defaultPick };
  }
  return { profile, ...(fallback ? { fallback } : {}) };
}

export function modelMapSummary(map: ModelMap | undefined, fallbackDefault: ModelPick | null): string {
  if (!map || map.profile === "single") {
    return fallbackDefault ? `One model: ${fallbackDefault.name}` : "One model for the whole run";
  }
  if (map.profile === "balanced") {
    const split = fallbackDefault ? splitFromRoles(map.roles, fallbackDefault) : undefined;
    return split
      ? `Difficult: ${split.difficult.name} · Easy: ${split.easy.name} · Unsafe: ${split.unsafe.name}`
      : "Split across difficult, easy, and unsafe tasks";
  }
  if (map.profile === "permission") {
    return map.fallback
      ? `If a model refuses, that job switches to ${map.fallback.name}`
      : "Keep a backup model ready if one refuses";
  }
  const jobs = MODEL_JOB_GROUPS.filter(group => group.roles.some(role => map.roles?.[role])).length;
  return jobs ? `Custom setup for ${jobs} job group${jobs === 1 ? "" : "s"}` : "Custom model setup";
}
