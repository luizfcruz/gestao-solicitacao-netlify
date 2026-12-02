-- Execute UMA VEZ no SQL Editor do Supabase, sem apagar nenhum dado.
INSERT INTO storage.buckets(id,name,public,file_size_limit,allowed_mime_types) VALUES('planilhas-importacao','planilhas-importacao',false,26214400,ARRAY['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet']) ON CONFLICT(id) DO NOTHING;
