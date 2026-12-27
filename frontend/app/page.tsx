"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { getToken } from "@/lib/api";

export default function HomePage() {
  const router = useRouter();

  useEffect(() => {
    router.replace(getToken() ? "/dashboard" : "/login");
  }, [router]);

  return (
    <main className="grid min-h-screen place-items-center px-6">
      <div className="flex items-center gap-3 text-sm tracking-[0.24em] text-ice-200">
        <span className="spinner" aria-hidden="true" />
        ABRINDO O DUST PANEL
      </div>
    </main>
  );
}
