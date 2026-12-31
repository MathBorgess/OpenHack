import { z } from "zod";

const hash = z.string().regex(/^[a-f0-9]{64}$/);
export const diagnosisConsent = z.object({
  consent: z.literal(true), revision: hash, target: hash,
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
  target: { id: string; label: string; model: string };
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
