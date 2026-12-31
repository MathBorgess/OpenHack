import { z } from "zod";
import { providerIds, type ProviderRef } from "./providers";

export const diagnosisSelection = z.object({
  provider: z.union([z.enum(providerIds), z.string().regex(/^custom:[a-f0-9-]{36}$/).transform(value => value as ProviderRef)]),
  model: z.string().trim().min(1).max(200).regex(/^[^\u0000-\u001f\u007f]+$/),
}).strict();
export type DiagnosisSelection = z.infer<typeof diagnosisSelection>;

const hash = z.string().regex(/^[a-f0-9]{64}$/);
export const diagnosisConsent = z.object({
  consent: z.literal(true), revision: hash, target: hash, selection: diagnosisSelection.optional(),
  // An uncertain provider call must never be reissued on a page reload.
  retry: z.string().uuid().optional(),
}).strict();
export type DiagnosisConsent = z.infer<typeof diagnosisConsent>;

export const diagnosisLayers = {
  requirements: "Requisitos e papéis", coordination: "Coordenação", history: "Contexto e memória",
  termination: "Encerramento", verification: "Verificação", telemetry: "Qualidade dos registros",
} as const;
export type DiagnosisLayer = keyof typeof diagnosisLayers;
export interface DiagnosisItem {
  episode: string; layer: DiagnosisLayer;
  hypothesis: string; alternative: string; change: string; test: string; criterion: string;
}
export interface DiagnosisView {
  target: DiagnosisSelection & { id: string; label: string };
  revision: string;
  status: "idle" | "running" | "ready" | "failed" | "uncertain" | "empty";
  sampled: number;
  total: number;
  retry?: string;
  reason?: "configuration" | "invalid" | "connection" | "interrupted";
  result?: {
    generatedAt: string;
    items: DiagnosisItem[];
    usage?: { input: number; output: number };
  };
}
