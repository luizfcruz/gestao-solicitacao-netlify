"""Gera SQL local da cópia SQLite original; nunca versionar o arquivo produzido."""
import sqlite3, sys
from pathlib import Path

TABLES = ['secretarias','vereadores','usuarios','solicitacoes','movimentacoes','auditoria','importacoes']

def literal(value):
    if value is None: return 'NULL'
    if isinstance(value, (int,float)): return str(value)
    return "'" + str(value).replace("'", "''") + "'"

def main():
    if len(sys.argv) != 3:
        raise SystemExit('Uso: python scripts/gerar_migracao.py CAMINHO_ORIGINAL.db migration_data.sql')
    db,out = Path(sys.argv[1]),Path(sys.argv[2])
    if not db.is_file(): raise SystemExit('Banco original não encontrado.')
    if out.exists(): raise SystemExit('O arquivo de destino já existe. Não vou sobrescrever.')
    cx=sqlite3.connect(f'file:{db.resolve()}?mode=ro',uri=True)
    cx.row_factory=sqlite3.Row
    statements=['BEGIN;', 'SET LOCAL statement_timeout = 0;']
    for table in TABLES:
        cols={r['name'] for r in cx.execute(f'PRAGMA table_info({table})')}
        if not cols: continue
        targetcols=[c for c in cols if c!='criado_em'] + (['criado_em'] if 'criado_em' in cols else [])
        # Preserva hashes scrypt e vínculo dos usuários, sem divulgar senhas no GitHub.
        for r in cx.execute('SELECT * FROM '+table):
            names=list(targetcols)
            values=[r[n] for n in names]
            statements.append('INSERT INTO public.'+table+' ('+','.join(names)+') VALUES ('+','.join(map(literal,values))+') ON CONFLICT DO NOTHING;')
        if 'id' in cols and table in {'usuarios','solicitacoes','movimentacoes','auditoria','importacoes'}:
            statements.append(f"SELECT setval(pg_get_serial_sequence('public.{table}','id'), GREATEST(1,COALESCE((SELECT MAX(id) FROM public.{table}),1)), true);")
    statements.append('COMMIT;')
    out.write_text('\n'.join(statements)+'\n',encoding='utf-8')
    print('SQL gerado localmente:',out,'\nATENÇÃO: contém registros e hashes de senhas. NÃO envie ao GitHub.')

if __name__=='__main__': main()
