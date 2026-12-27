# Dust Panel — frontend

Frontend privado do Dust Panel em Next.js 14 (App Router), TypeScript,
Tailwind CSS, Leaflet e React Flow. O tema Hyoga usa azul-marinho profundo,
azul-gelo/ciano, prata, constelação e cristais abstratos em CSS/SVG.

## Desenvolvimento

```bash
cp .env.example .env.local
npm install
npm run dev
```

A interface abre em `http://localhost:3000` e chama a API definida em
`NEXT_PUBLIC_API_URL` (padrão: `http://localhost:8000`).

> `NEXT_PUBLIC_*` vai para o bundle do navegador. Nunca coloque senha, JWT
> secret ou chave de API nessa variável. As chaves dos módulos pertencem ao
> `.env` do backend/workers.

## Contratos consumidos

- `POST /api/login`
- `GET /api/modules` → `{ modules }`
- `POST /api/scans`
- `GET /api/scans`
- `GET /api/scans/{id}`
- `GET /api/scans/{id}/map` → `{ points }`
- `GET /api/scans/{id}/graph` → `{ nodes, edges }`
- `DELETE /api/scans/{id}`
- `POST /api/exif` (`multipart/form-data`, campo `file`)

O JWT retornado pelo login fica em `sessionStorage`, é enviado como
`Authorization: Bearer <token>` e é removido no logout ou em resposta `401`.

## Validação

```bash
npm run typecheck
npm run build
```
