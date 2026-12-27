"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import HyogaBackdrop from "@/components/HyogaBackdrop";
import { ApiError, getToken, login } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [checkingSession, setCheckingSession] = useState(true);

  useEffect(() => {
    if (getToken()) {
      router.replace("/dashboard");
      return;
    }
    setCheckingSession(false);
  }, [router]);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await login(username.trim(), password);
      router.replace("/dashboard");
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Não foi possível entrar agora. Tente novamente.",
      );
      setPassword("");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="relative grid min-h-screen place-items-center overflow-hidden px-4 py-10 sm:px-6">
      <HyogaBackdrop />

      <section className="relative grid w-full max-w-6xl overflow-hidden rounded-[2rem] ice-panel crystal-edge lg:grid-cols-[1.15fr_0.85fr]">
        <div className="relative hidden min-h-[640px] overflow-hidden border-r border-ice-300/12 p-10 lg:flex lg:flex-col lg:justify-between">
          <div>
            <div className="flex items-center gap-3">
              <div className="grid h-12 w-12 place-items-center rounded-2xl border border-ice-200/35 bg-ice-400/10 shadow-glow">
                <svg viewBox="0 0 64 64" className="h-8 w-8" aria-hidden="true">
                  <path d="M32 4 46 25 32 60 18 25Z" fill="none" stroke="#bae6fd" strokeWidth="3" />
                  <path d="M18 25h28M32 4v56M18 25l14 13 14-13" fill="none" stroke="#38bdf8" strokeWidth="2" />
                </svg>
              </div>
              <div>
                <p className="text-xs font-black uppercase tracking-[0.34em] text-ice-300">
                  Acesso privado
                </p>
                <h1 className="mt-1 text-3xl font-black tracking-tight text-white">
                  DUST PANEL
                </h1>
              </div>
            </div>

            <h2 className="mt-20 max-w-xl text-5xl font-black leading-[1.02] tracking-tight text-ice-50">
              O gelo guarda
              <span className="block bg-gradient-to-r from-white via-ice-200 to-cyan-400 bg-clip-text text-transparent">
                cada rastro.
              </span>
            </h2>
            <p className="mt-6 max-w-lg text-base leading-7 text-slate-300">
              OSINT autorizado em um painel fechado: módulos locais e APIs,
              mapa de infraestrutura e graph de entidades sem transformar a
              investigação em vitrine.
            </p>
          </div>

          <div className="grid grid-cols-3 gap-3 text-sm">
            {[
              ["JWT", "sessão protegida"],
              ["Local", "dados no servidor"],
              ["Graph", "entidades ligadas"],
            ].map(([title, text]) => (
              <div key={title} className="rounded-2xl border border-ice-300/12 bg-navy-950/55 p-4">
                <p className="font-black uppercase tracking-[0.18em] text-ice-200">{title}</p>
                <p className="mt-1 text-slate-400">{text}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="relative flex min-h-[620px] flex-col justify-center p-6 sm:p-10 lg:p-12">
          <div className="mb-10 lg:hidden">
            <p className="text-xs font-black uppercase tracking-[0.34em] text-ice-300">
              Acesso privado
            </p>
            <h1 className="mt-2 text-4xl font-black tracking-tight text-white">
              DUST PANEL
            </h1>
            <p className="mt-3 text-sm leading-6 text-slate-400">
              OSINT autorizado, mapa e graph em um painel fechado.
            </p>
          </div>

          <div>
            <p className="text-xs font-black uppercase tracking-[0.28em] text-ice-300">
              Identificação
            </p>
            <h2 className="mt-3 text-3xl font-black tracking-tight text-white">
              Entrar no painel
            </h2>
            <p className="mt-3 text-sm leading-6 text-slate-400">
              Use somente a credencial configurada no servidor. A sessão fica
              guardada nesta aba e expira conforme o JWT emitido pela API.
            </p>
          </div>

          <form className="mt-9 space-y-5" onSubmit={handleSubmit}>
            <div>
              <label htmlFor="username" className="mb-2 block text-sm font-bold text-ice-100">
                Username
              </label>
              <input
                id="username"
                name="username"
                type="text"
                autoComplete="username"
                autoCapitalize="none"
                spellCheck={false}
                required
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                className="field px-4 py-3.5"
                placeholder="usuário"
                disabled={submitting || checkingSession}
              />
            </div>

            <div>
              <label htmlFor="password" className="mb-2 block text-sm font-bold text-ice-100">
                Password
              </label>
              <input
                id="password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                className="field px-4 py-3.5"
                placeholder="••••••••••••"
                disabled={submitting || checkingSession}
              />
            </div>

            {error ? (
              <div
                role="alert"
                className="rounded-xl border border-rose-300/30 bg-rose-500/10 px-4 py-3 text-sm leading-6 text-rose-100"
              >
                {error}
              </div>
            ) : null}

            <button
              type="submit"
              disabled={submitting || checkingSession || !username.trim() || !password}
              className="primary-button flex w-full items-center justify-center gap-3 rounded-xl px-5 py-3.5 font-black uppercase tracking-[0.14em]"
            >
              {submitting || checkingSession ? (
                <span className="spinner border-navy-900/25 border-t-navy-950" aria-hidden="true" />
              ) : null}
              {checkingSession ? "Verificando sessão" : submitting ? "Autenticando" : "Entrar"}
            </button>
          </form>

          <div className="mt-9 flex items-start gap-3 rounded-2xl border border-ice-300/12 bg-navy-950/55 p-4 text-sm leading-6 text-slate-400">
            <span className="mt-1 h-2.5 w-2.5 flex-none rotate-45 bg-ice-300 shadow-glow" aria-hidden="true" />
            <p>
              Não compartilhe este endereço nem a credencial. Módulos sem chave
              são pulados sem interromper os demais.
            </p>
          </div>
        </div>
      </section>
    </main>
  );
}
