import type { TargetType } from "./types";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const ETH_RE = /^0x[a-fA-F0-9]{40}$/;
const BTC_RE = /^(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,39})$/;
const USERNAME_RE = /^@?[a-zA-Z0-9._-]{2,64}$/;
// E.164: "+" obrigatório e 8-15 dígitos; número puro sem "+" é username.
const PHONE_RE = /^\+[0-9\s().-]{7,}$/;
// Prospecção: "empresas: padaria em Campinas" (aceita "empresa:").
const COMPANY_QUERY_RE = /^empresas?\s*:\s*.{2,}?\s+em\s+.{2,}$/i;

export function detectTargetType(raw: string): TargetType {
  const target = raw.trim();
  if (!target) return "unknown";
  if (COMPANY_QUERY_RE.test(target)) return "company_query";
  if (EMAIL_RE.test(target)) return "email";
  if (IPV4_RE.test(target) || target.includes(":")) {
    // IPv6 é validado de forma definitiva pelo backend; aqui é só o rótulo visual.
    if (IPV4_RE.test(target) || /^[0-9a-fA-F:]+$/.test(target)) return "ip";
  }
  if (ETH_RE.test(target) || BTC_RE.test(target)) return "wallet";
  if (/^https?:\/\//i.test(target)) return "url";
  if (DOMAIN_RE.test(target)) return "domain";
  if (PHONE_RE.test(target)) {
    const digits = target.replace(/\D/g, "");
    if (digits.length >= 8 && digits.length <= 15 && !digits.startsWith("0")) {
      return "phone";
    }
  }
  if (USERNAME_RE.test(target)) return "username";
  return "unknown";
}

export const TARGET_LABELS: Record<TargetType, string> = {
  username: "username",
  email: "e-mail",
  domain: "domínio",
  ip: "IP",
  url: "URL",
  wallet: "carteira",
  phone: "telefone",
  company_query: "empresas",
  file: "arquivo",
  unknown: "alvo",
};

export function moduleSupportsTarget(
  targetTypes: string[] | undefined,
  targetType: TargetType,
): boolean {
  if (!targetTypes?.length || targetType === "unknown") return true;
  const normalized = targetTypes.map((type) => type.toLowerCase());
  if (normalized.includes(targetType)) return true;
  if (targetType === "url" && normalized.includes("domain")) return true;
  if (targetType === "domain" && normalized.includes("url")) return true;
  return false;
}
