-- Executar UMA VEZ no Supabase SQL Editor antes de atualizar o GitHub.
-- Guarda blocos temporários da planilha para análise e importação atômica.
-- Não apaga solicitações, vereadores, usuários nem registros existentes.
CREATE TABLE IF NOT EXISTS public.importacao_uploads (
 id UUID PRIMARY KEY,
 usuario_id BIGINT NOT NULL REFERENCES public.usuarios(id) ON DELETE CASCADE,
 nome_original TEXT NOT NULL,
 tamanho BIGINT NOT NULL CHECK(tamanho BETWEEN 1 AND 26214400),
 total_blocos INTEGER NOT NULL CHECK(total_blocos BETWEEN 1 AND 100),
 criado_em TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS public.importacao_upload_blocos (
 upload_id UUID NOT NULL REFERENCES public.importacao_uploads(id) ON DELETE CASCADE,
 indice INTEGER NOT NULL CHECK(indice >= 0),
 conteudo BYTEA NOT NULL,
 PRIMARY KEY(upload_id,indice)
);
REVOKE ALL ON public.importacao_uploads,public.importacao_upload_blocos FROM anon,authenticated;
-- Limpeza eventual: executar no SQL Editor quando necessário (não obrigatório agora):
-- DELETE FROM public.importacao_uploads WHERE criado_em < NOW() - INTERVAL '24 hours';
