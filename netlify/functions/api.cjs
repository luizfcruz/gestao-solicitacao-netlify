'use strict';
const crypto = require('node:crypto');
const { Pool } = require('pg');
const { createClient } = require('@supabase/supabase-js');
let storageClient;
function storage(){if(!process.env.SUPABASE_URL||!process.env.SUPABASE_SERVICE_ROLE_KEY)throw fail(503,'Configuração de armazenamento ausente.');return storageClient ||= createClient(process.env.SUPABASE_URL,process.env.SUPABASE_SERVICE_ROLE_KEY,{auth:{persistSession:false,autoRefreshToken:false}});}
let pool;
function db(){if(!process.env.DATABASE_URL)throw new Error('DATABASE_URL não configurada.');return pool ||= new Pool({connectionString:process.env.DATABASE_URL,ssl:{rejectUnauthorized:false},max:2,idleTimeoutMillis:10000,connectionTimeoutMillis:10000});}
const fail=(code,detail)=>Object.assign(new Error(detail),{status:code});
const cookieName='gestao_sessao';
const importSecretarias=["Agricultura", "Compliance", "Comunicação", "Cultura", "Educação", "Emprego", "Finanças", "Governo", "Habitação", "Justiça", "Meio Ambiente", "Obras", "Planejamento", "Promoção Social", "Regional da Zona Leste", "Regional do Pirapitingui", "Relações Institucionais", "Saúde", "Segurança Pública", "Serviços Rurais", "Turismo", "CIS", "FUNSSOL"];
const importVereadores=[["NETO BELUCI", "Alcides Beluci Neto", 1], ["ANA ROSA D'ELBOUX", "Ana Rosa D'Elboux", 1], ["LUISINHO SILVEIRA", "Antonio Luiz da Silveira", 1], ["BALBINA", "Balbina de Oliveira de Paula Santos", 1], ["DONIZETTI ANDRÉ", "Benedito José Donizetti André", 1], ["ENG.EDUARDO ALVES", "Eduardo Luiz Alves da Silva", 1], ["ELAINE DO POSTO", "Elaine Cristina Vieira", 1], ["REBERT DO GÁS", "Hurreberton Aparecido dos Santos Pereira", 1], ["JOSÉ GALVÃO", "Dr. José Galvão Moreira Filho", 1], ["PATRÍCIA DA ASPA", "Patricia Gollitsch Daunt", 1], ["EDUARDO ORTIZ", "Paulo Eduardo Andrade Ortiz", 1], ["MARCÃO", "Dr. Marcos Roberto dos Santos", 1], ["THIAGO GONÇALES", "Thiago Gonçales", 1], ["MOACIR COVA", null, 0]];
const statusMap={EM_ANDAMENTO:'Em andamento',CONCLUIDA:'Concluído',A_VERIFICAR:'A verificar'};
const cookie=(e)=>Object.fromEntries((e.headers.cookie||e.headers.Cookie||'').split(';').map(x=>x.trim().split('=').map(decodeURIComponent)).filter(x=>x.length===2));
const SHA=v=>crypto.createHash('sha256').update(v).digest('hex');
const token=()=>crypto.randomBytes(32).toString('base64url');
function hashPassword(pass){if(typeof pass!=='string'||pass.length<6||pass.length>256)throw fail(400,'Senha: entre 6 e 256 caracteres.');const salt=crypto.randomBytes(16);const digest=crypto.scryptSync(pass,salt,32,{N:16384,r:8,p:1});return `scrypt$16384$8$1$${salt.toString('hex')}$${digest.toString('hex')}`;}
function matchPassword(pass,stored){try{const [method,n,r,p,salt,hash]=stored.split('$');if(method!=='scrypt')return false;const a=crypto.scryptSync(String(pass),Buffer.from(salt,'hex'),32,{N:Number(n),r:Number(r),p:Number(p)});const b=Buffer.from(hash,'hex');return a.length===b.length&&crypto.timingSafeEqual(a,b);}catch{return false;}}
const json=(status,body,headers={})=>({statusCode:status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',...headers},body:JSON.stringify(body)});
const secureCookie=(value,max=28800)=>`${cookieName}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${max}`;
const trim=v=>String(v??'').trim();
const normalize=v=>trim(v).normalize('NFD').replace(/[\u0300-\u036f]/g,'').toUpperCase().replace(/[^0-9A-Z]/g,'');
const validISO=v=>/^\d{4}-\d{2}-\d{2}$/.test(v)&&!Number.isNaN(Date.parse(v+'T12:00:00Z'));
const roleValidate=(x)=>{
 if(!['ADMIN','SECRETARIA','VEREADOR'].includes(x.perfil))throw fail(400,'Perfil inválido.');
 if((x.perfil==='ADMIN'&&(x.secretaria_id||x.vereador_id))||(x.perfil==='SECRETARIA'&&(!x.secretaria_id||x.vereador_id))||(x.perfil==='VEREADOR'&&(!x.vereador_id||x.secretaria_id)))throw fail(400,'Vínculo do perfil inválido.');
 if(!/^[a-z0-9._-]{1,80}$/.test(trim(x.login).toLowerCase()))throw fail(400,'Login inválido.');
 if(!trim(x.nome)||trim(x.nome).length>150)throw fail(400,'Informe o nome.');
};
async function one(q,params=[]){return (await db().query(q,params)).rows[0];}
async function all(q,params=[]){return (await db().query(q,params)).rows;}
async function auth(event,method,pathname){const t=cookie(event)[cookieName];if(!t)throw fail(401,'Faça login para continuar.');
 const user=await one(`SELECT u.id,u.login,u.nome,u.perfil,u.secretaria_id,u.vereador_id,u.trocar_senha,s.csrf_token,s.expira_em
 FROM public.sessoes s JOIN public.usuarios u ON u.id=s.usuario_id WHERE s.token_hash=$1 AND u.ativo=1`,[SHA(t)]);
 if(!user||Date.parse(user.expira_em)<Date.now())throw fail(401,'Sessão expirada. Entre novamente.');
 if(user.trocar_senha&&!['auth/me','auth/trocar-senha','auth/logout'].includes(pathname))throw fail(403,'Troque sua senha provisória antes de continuar.');
 if(!['GET','HEAD'].includes(method) && pathname!=='auth/login'){
   const sent=event.headers['x-csrf-token']||event.headers['X-CSRF-Token']||'';
   if(sent!==user.csrf_token)throw fail(403,'Validação da sessão inválida.');
   const origin=event.headers.origin||event.headers.Origin;
   const host=event.headers.host||event.headers.Host;
   if(origin && new URL(origin).host!==host)throw fail(403,'Origem não autorizada.');
 }
 return user;
}
function requireRole(user,...roles){if(!roles.includes(user.perfil))throw fail(403,'Este perfil não tem permissão para esta ação.');}
async function scopedList(user){let where='';const args=[];
 if(user.perfil==='VEREADOR'){where='WHERE r.vereador_id=$1';args.push(user.vereador_id);}
 if(user.perfil==='SECRETARIA'){where='WHERE r.secretaria_id=$1';args.push(user.secretaria_id);}
 const result=await all(`SELECT r.*,s.nome AS secretaria,v.nome_popular AS vereador_cadastro FROM public.solicitacoes r
 JOIN public.secretarias s ON s.id=r.secretaria_id LEFT JOIN public.vereadores v ON v.id=r.vereador_id ${where} ORDER BY r.id`,args);
 return result.map(r=>({id:Number(r.id),secretaria:r.secretaria,vereador:r.vereador_cadastro||r.solicitante_original||'',
   data:r.data_solicitacao||'',data_original:r.data_solicitacao_original||'',oficio:r.numero_oficio||'',demanda:r.descricao||'',
   status:statusMap[r.status]||r.status,conclusao:r.data_conclusao||'',conclusao_original:r.data_conclusao_original||'',
   observacao:r.observacao||'',origem:r.origem_aba,linha_origem:r.origem_linha}));
}
const parseDate=v=>{
 if(v instanceof Date&&!Number.isNaN(v.valueOf()))return [v.toISOString().slice(0,10),v.toISOString()];
 const raw=trim(typeof v==='object'&&v?.text?v.text:v);if(!raw)return [null,null];
 let m=raw.match(/^(\d{2})\/(\d{2})\/(\d{2}|\d{4})$/);
 if(m){let year=Number(m[3]);if(m[3].length===2)year+=year>=70?1900:2000;
 const d=new Date(Date.UTC(year,Number(m[2])-1,Number(m[1])));
 if(d.getUTCFullYear()===year&&d.getUTCMonth()===Number(m[2])-1&&d.getUTCDate()===Number(m[1]))return [d.toISOString().slice(0,10),raw];
 }
 if(/^\d{4}-\d{2}-\d{2}$/.test(raw)&&validISO(raw))return [raw,raw];
 return [null,raw];
};
function normField(v){return normalize(v).replace(/[^0-9A-Z]/g,'');}
const importKey=r=>[r.secretaria_id,normField(r.solicitante_original),normField(r.numero_oficio),r.data_solicitacao||'',normField(r.descricao)].join('|');
function classifyImport(incoming,existing){
 const byOrigin=new Map(existing.map(r=>[r.origem_aba+'|'+r.origem_linha,r]));
 const byKey=new Map(existing.map(r=>[importKey(r),r]));
 const sources=new Set(),keys=new Set(),newRecords=[],reviews=[];let repeated=0;
 for(const r of incoming){
  const source=r.origem_aba+'|'+r.origem_linha,key=importKey(r);
  if(sources.has(source)||keys.has(key)){repeated++;continue;}
  sources.add(source);keys.add(key);
  const old=byOrigin.get(source)||byKey.get(key);
  if(!old)newRecords.push(r);
  else if(importKey(old)===key&&['status','observacao','data_conclusao'].every(f=>trim(old[f])===trim(r[f])))repeated++;
  else reviews.push({aba:r.origem_aba,linha:r.origem_linha,oficio:r.numero_oficio,
    motivo:'Registro já existente com dados diferentes; preservado no banco.'});
 }
 return {newRecords,repeated,reviews};
}

// Importação CSV direta: evita processamento XLSX e tabelas de blocos.
const CSV_MAX=2*1024*1024;
function csvRows(text){
 const rows=[];let row=[],cell='',quoted=false;
 for(let i=0;i<text.length;i++){
  const c=text[i];
  if(quoted){if(c==='"'&&text[i+1]==='"'){cell+='"';i++;}else if(c==='"')quoted=false;else cell+=c;}
  else if(c==='"'){if(cell!=='')throw fail(422,'Aspas CSV fora de posição.');quoted=true;}
  else if(c===','){row.push(cell);cell='';}
  else if(c==='\n'||c==='\r'){if(c==='\r'&&text[i+1]==='\n')i++;row.push(cell);if(row.some(v=>v.trim()))rows.push(row);row=[];cell='';}
  else cell+=c;
 }
 if(quoted)throw fail(422,'CSV com campo entre aspas não finalizado.');
 if(cell||row.length){row.push(cell);if(row.some(v=>v.trim()))rows.push(row);}
 return rows;
}
function parseCsvImport(buffer){
 if(buffer.length>CSV_MAX)throw fail(413,'CSV deve ter no máximo 2 MB.');
 let content=new TextDecoder('utf-8',{fatal:true}).decode(buffer);
 if(content.charCodeAt(0)===0xFEFF)content=content.slice(1);
 const data=csvRows(content);
 if(data.length<2||data.length>20002)throw fail(422,'CSV vazio ou com mais de 20 mil linhas.');
 const headings=data[0].map(normField);
 const required=['DATA','DATADECONCLUSAO','OFICIO','SOLICITANTE','VEREADOR','DEMANDA','ORGAO','SITUACAO','RESPOSTA','OBSERVACOES','ORIGEM'];
 const positions=required.map(n=>headings.indexOf(n));
 if(positions.includes(-1))throw fail(422,'Colunas CSV incompatíveis. Use o arquivo consolidado com as 11 colunas originais.');
 const sidByName=new Map(importSecretarias.map((name,i)=>[normField(name),i+1]));
 const vidByName=new Map(importVereadores.map((item,i)=>[normField(item[0]),i+1]));
 const records=[],unknownOrgs=new Set(),unknownPeople=new Set();
 for(let i=1;i<data.length;i++){
  const columns=data[i];if(columns.length!==headings.length)throw fail(422,`CSV com quantidade incorreta de colunas na linha ${i+1}.`);
  const get=n=>trim(columns[positions[required.indexOf(n)]]);
  const org=get('ORGAO'),orgKey=normField(org).replace(/^SEC/,'');
  const sid=sidByName.get(orgKey);
  if(!sid){unknownOrgs.add(org);continue;}
  const requester=get('SOLICITANTE'),councilor=get('VEREADOR')||requester;
  const vid=vidByName.get(normField(councilor))||null;
  if(councilor&&!vid)unknownPeople.add(councilor);
  const source=get('ORIGEM'),sourceMatch=source.match(/^(.*)!(\d+)$/);
  const [start,startOriginal]=parseDate(get('DATA')),[end,endOriginal]=parseDate(get('DATADECONCLUSAO'));
  const statusOriginal=get('SITUACAO'),statusNorm=normField(statusOriginal);
  const status=statusNorm==='CONCLUIDO'?'CONCLUIDA':statusNorm==='EMANDAMENTO'?'EM_ANDAMENTO':'A_VERIFICAR';
  const reply=get('RESPOSTA'),notes=get('OBSERVACOES');
  records.push({secretaria_id:sid,vereador_id:vid,solicitante_original:requester,
   numero_oficio:get('OFICIO'),descricao:get('DEMANDA'),data_solicitacao:start,
   data_solicitacao_original:startOriginal,status,status_original:statusOriginal,
   data_conclusao:end,data_conclusao_original:endOriginal,tempo_espera_original:'',
   observacao:reply?([notes,`Resposta: ${reply}`].filter(Boolean).join('\n')):notes,
   origem_aba:sourceMatch?sourceMatch[1]:org,origem_linha:sourceMatch?Number(sourceMatch[2]):i+1});
 }
 if(unknownOrgs.size)throw fail(422,'Órgãos não reconhecidos: '+[...unknownOrgs].slice(0,8).join(', '));
 if(!records.length)throw fail(422,'Nenhuma solicitação reconhecida no CSV.');
 return {records,unknownPeople:[...unknownPeople]};
}
async function importCsvData(path,user,method,input){
 requireRole(user,'ADMIN');if(method!=='POST')throw fail(405,'Método não permitido.');
 if(typeof input.dados!=='string'||input.dados.length>Math.ceil(CSV_MAX*4/3)+8||!/^[A-Za-z0-9+/]+={0,2}$/.test(input.dados))throw fail(400,'Dados CSV inválidos.');
 const bytes=Buffer.from(input.dados,'base64');
 if(bytes.length<20||bytes.length>CSV_MAX)throw fail(413,'CSV deve ter até 2 MB.');
 const digest=SHA(bytes);
 const {records:incoming,unknownPeople}=parseCsvImport(bytes);
 const title=trim(input.nome);
 if(!/\.csv$/i.test(title)||title.length>180)throw fail(400,'Selecione um arquivo CSV.');
 if(path==='importacao/csv/previa'){
  const existing=await all('SELECT * FROM public.solicitacoes');
  const {newRecords,repeated,reviews}=classifyImport(incoming,existing);
  return json(200,{total_lidos:incoming.length,novos:newRecords.length,repetidos:repeated,
   divergentes:reviews.length,exemplos_revisao:reviews.slice(0,12),
   vereadores_nao_reconhecidos:unknownPeople,
   status_a_verificar:incoming.filter(r=>r.status==='A_VERIFICAR').length,
   datas_nao_interpretadas:incoming.filter(r=>r.data_solicitacao_original&&!r.data_solicitacao).length,
   arquivo_sha256:digest});
 }
 if(path!=='importacao/csv/confirmar')throw fail(404,'Rota de importação desconhecida.');
 if(!/^[a-f0-9]{64}$/.test(input.arquivo_sha256||'')||input.arquivo_sha256!==digest)throw fail(409,'Arquivo diferente do analisado. Analise novamente.');
 const client=await db().connect();
 try{
  await client.query('BEGIN');
  await client.query('SELECT pg_advisory_xact_lock(75001234)');
  for(let i=0;i<importSecretarias.length;i++)await client.query('INSERT INTO public.secretarias(id,nome) VALUES($1,$2) ON CONFLICT(id) DO NOTHING',[i+1,importSecretarias[i]]);
  for(let i=0;i<importVereadores.length;i++){
   const [popular,complete,active]=importVereadores[i];
   await client.query('INSERT INTO public.vereadores(id,nome_popular,nome_completo,ativo) VALUES($1,$2,$3,$4) ON CONFLICT(id) DO NOTHING',[i+1,popular,complete,active]);
  }
  const existing=(await client.query('SELECT * FROM public.solicitacoes')).rows;
  const {newRecords,repeated,reviews}=classifyImport(incoming,existing);
  const columns=['secretaria_id','vereador_id','solicitante_original','numero_oficio','descricao','data_solicitacao','data_solicitacao_original','status','status_original','data_conclusao','data_conclusao_original','tempo_espera_original','observacao','origem_aba','origem_linha'];
  for(let offset=0;offset<newRecords.length;offset+=70){
   const subset=newRecords.slice(offset,offset+70),params=[];
   const tuples=subset.map(r=>'('+columns.map(col=>{params.push(r[col]);return '$'+params.length}).join(',')+')');
   await client.query(`INSERT INTO public.solicitacoes(${columns.join(',')}) VALUES ${tuples.join(',')}`,params);
  }
  await client.query('INSERT INTO public.importacoes(arquivo_fonte,total_registros,registros_revisao) VALUES($1,$2,$3)',[title,newRecords.length,reviews.length]);
  await client.query("INSERT INTO public.auditoria(usuario_id,acao,entidade,detalhes) VALUES($1,'IMPORTAR_PLANILHA','importacoes',$2)",[user.id,JSON.stringify({importados:newRecords.length,repetidos:repeated,divergentes:reviews.length})]);
  await client.query('COMMIT');
  return json(200,{importados:newRecords.length,repetidos:repeated,divergentes:reviews.length,total_lidos:incoming.length});
 }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
}

async function handler(event){const method=event.httpMethod||'GET';const path=(event.path||'').replace(/^.*?(?:\/api\/|\/\.netlify\/functions\/api\/)/,'').replace(/^\/+|\/+$/g,'');
 const input=event.body?JSON.parse(event.body):{};
 if(path==='auth/login'&&method==='POST'){
   const login=trim(input.login).toLowerCase();const u=await one('SELECT * FROM public.usuarios WHERE lower(login)=$1 AND ativo=1',[login]);
   if(!u||!matchPassword(input.senha,u.senha_hash))throw fail(401,'Usuário ou senha incorretos.');
   const t=token(),csrf=token(),expiry=new Date(Date.now()+8*3600000).toISOString();
   await db().query('DELETE FROM public.sessoes WHERE expira_em<$1',[new Date().toISOString()]);
   await db().query('INSERT INTO public.sessoes(token_hash,usuario_id,csrf_token,expira_em) VALUES($1,$2,$3,$4)',[SHA(t),u.id,csrf,expiry]);
   return json(200,{ok:true},{'Set-Cookie':secureCookie(t)});
 }
 const user=await auth(event,method,path);
 if(path==='auth/me'&&method==='GET')return json(200,{id:Number(user.id),login:user.login,nome:user.nome,perfil:user.perfil,secretaria_id:user.secretaria_id,vereador_id:user.vereador_id,csrf_token:user.csrf_token,trocar_senha:Boolean(user.trocar_senha)});
 if(path==='auth/logout'&&method==='POST'){
   const t=cookie(event)[cookieName];await db().query('DELETE FROM public.sessoes WHERE token_hash=$1',[SHA(t)]);
   return json(200,{ok:true},{'Set-Cookie':secureCookie('',0)});
 }
 if(path==='auth/trocar-senha'&&method==='POST'){
   const existing=await one('SELECT senha_hash FROM public.usuarios WHERE id=$1',[user.id]);
   if(!matchPassword(input.senha_atual,existing.senha_hash))throw fail(400,'Senha atual incorreta.');
   if(input.nova_senha===input.senha_atual)throw fail(400,'Escolha uma senha diferente.');
   await db().query('UPDATE public.usuarios SET senha_hash=$1,trocar_senha=0 WHERE id=$2',[hashPassword(input.nova_senha),user.id]);
   const t=cookie(event)[cookieName];await db().query('DELETE FROM public.sessoes WHERE usuario_id=$1 AND token_hash<>$2',[user.id,SHA(t)]);
   await db().query("INSERT INTO public.auditoria(usuario_id,acao,entidade,entidade_id) VALUES ($1,'ALTERAR_PROPRIA_SENHA','usuarios',$1)",[user.id]);
   return json(200,{ok:true});
 }
 if(path==='usuarios'&&method==='GET'){requireRole(user,'ADMIN');return json(200,await all('SELECT id,login,nome,perfil,secretaria_id,vereador_id,ativo FROM public.usuarios ORDER BY perfil,nome'));}
 if(path==='cadastros'&&method==='GET'){requireRole(user,'ADMIN');const [secretarias,vereadores]=await Promise.all([all('SELECT id,nome FROM public.secretarias ORDER BY nome'),all('SELECT id,nome_popular FROM public.vereadores ORDER BY nome_popular')]);return json(200,{secretarias,vereadores});}
 if(path==='usuarios'&&method==='POST'){
   requireRole(user,'ADMIN');roleValidate(input);
   const u=await one(`INSERT INTO public.usuarios(login,nome,senha_hash,perfil,secretaria_id,vereador_id,trocar_senha)
    VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,login`,[trim(input.login).toLowerCase(),trim(input.nome),hashPassword(input.senha),input.perfil,input.secretaria_id||null,input.vereador_id||null,input.perfil==='VEREADOR'?1:0]);
   await db().query("INSERT INTO public.auditoria(usuario_id,acao,entidade,entidade_id) VALUES($1,'CRIAR_USUARIO','usuarios',$2)",[user.id,u.id]);
   return json(200,u);
 }
 const edit=path.match(/^usuarios\/(\d+)$/);
 if(edit&&method==='PATCH'){
   requireRole(user,'ADMIN');roleValidate(input);const id=Number(edit[1]);
   if(id===Number(user.id)&&(input.perfil!=='ADMIN'||input.ativo===false))throw fail(400,'Não é possível desativar ou remover seu próprio perfil administrativo.');
   const updated=await one(`UPDATE public.usuarios SET login=$1,nome=$2,perfil=$3,secretaria_id=$4,vereador_id=$5,ativo=$6 WHERE id=$7 RETURNING id`,
    [trim(input.login).toLowerCase(),trim(input.nome),input.perfil,input.secretaria_id||null,input.vereador_id||null,input.ativo===false?0:1,id]);
   if(!updated)throw fail(404,'Usuário não encontrado.');
   if(input.nova_senha)await db().query('UPDATE public.usuarios SET senha_hash=$1,trocar_senha=$2 WHERE id=$3',[hashPassword(input.nova_senha),input.perfil==='VEREADOR'?1:0,id]);
   await db().query('DELETE FROM public.sessoes WHERE usuario_id=$1',[id]);
   await db().query("INSERT INTO public.auditoria(usuario_id,acao,entidade,entidade_id) VALUES ($1,'ATUALIZAR_USUARIO','usuarios',$2)",[user.id,id]);
   return json(200,{ok:true,senha_redefinida:Boolean(input.nova_senha)});
 }
 if(path==='solicitacoes'&&method==='GET')return json(200,await scopedList(user));
 if(path==='resumo'&&method==='GET'){
   const list=await scopedList(user);return json(200,{total:list.length,concluidas:list.filter(x=>x.status==='Concluído').length,em_andamento:list.filter(x=>x.status==='Em andamento').length,a_verificar:list.filter(x=>x.status==='A verificar').length});
 }
 if(path==='solicitacoes'&&method==='POST'){
   requireRole(user,'ADMIN','SECRETARIA');
   if(input.status!=='Em andamento'||input.conclusao)throw fail(400,'Uma nova solicitação deve começar em andamento.');
   if(!trim(input.demanda)||!validISO(input.data))throw fail(400,'Preencha descrição e data válida.');
   const s=await one('SELECT id FROM public.secretarias WHERE nome=$1',[input.secretaria]);
   const v=await one('SELECT id FROM public.vereadores WHERE nome_popular=$1',[input.vereador]);
   if(!s)throw fail(400,'Secretaria não encontrada.');
   if(user.perfil==='SECRETARIA'&&Number(s.id)!==Number(user.secretaria_id))throw fail(403,'Secretaria não autorizada.');
   const oficio=trim(input.oficio);
   if(oficio&&!['NAOFOIOFICIADO','SEMOFICIO','NAOINFORMADO','SEMNUMERO'].includes(normalize(oficio))){
     const prior=await all('SELECT id,numero_oficio FROM public.solicitacoes WHERE numero_oficio IS NOT NULL');
     const duplicate=prior.find(x=>normalize(x.numero_oficio)===normalize(oficio));
     if(duplicate)throw fail(409,`O ofício já existe na solicitação ${duplicate.id}.`);
   }
   const unique='CADASTRO_WEB',line=Date.now()*1000+crypto.randomInt(1000);
   const created=await one(`INSERT INTO public.solicitacoes (secretaria_id,vereador_id,solicitante_original,numero_oficio,descricao,data_solicitacao,status,status_original,observacao,origem_aba,origem_linha)
    VALUES ($1,$2,$3,$4,$5,$6,'EM_ANDAMENTO','Em andamento',$7,$8,$9) RETURNING id`,[s.id,v?.id||null,trim(input.vereador),oficio,trim(input.demanda),input.data,trim(input.observacao),unique,line]);
   await db().query("INSERT INTO public.auditoria(usuario_id,acao,entidade,entidade_id) VALUES($1,'CRIAR_SOLICITACAO','solicitacoes',$2)",[user.id,created.id]);
   return json(200,{id:Number(created.id)});
 }
 const match=path.match(/^solicitacoes\/(\d+)\/conclusao$/);
 if(match&&method==='PATCH'){
   requireRole(user,'SECRETARIA');const id=Number(match[1]),date=input.data_conclusao;
   if(!validISO(date)||date>new Date().toISOString().slice(0,10))throw fail(400,'Data de conclusão inválida ou futura.');
   const old=await one('SELECT id,secretaria_id,status,data_solicitacao,data_conclusao FROM public.solicitacoes WHERE id=$1 AND secretaria_id=$2',[id,user.secretaria_id]);
   if(!old)throw fail(404,'Solicitação não encontrada.');
   if(old.status!=='EM_ANDAMENTO'||old.data_conclusao)throw fail(409,'Solicitação não está aberta para conclusão.');
   if(old.data_solicitacao&&date<old.data_solicitacao)throw fail(400,'Conclusão anterior à solicitação.');
   const result=await one("UPDATE public.solicitacoes SET status='CONCLUIDA',data_conclusao=$1,atualizado_em=CURRENT_TIMESTAMP::text WHERE id=$2 AND secretaria_id=$3 AND status='EM_ANDAMENTO' AND data_conclusao IS NULL RETURNING id",[date,id,user.secretaria_id]);
   if(!result)throw fail(409,'A solicitação já foi atualizada.');
   await db().query("INSERT INTO public.movimentacoes(solicitacao_id,usuario_id,tipo,descricao,status_anterior,status_novo) VALUES ($1,$2,'CONCLUSAO',$3,'EM_ANDAMENTO','CONCLUIDA')",[id,user.id,`Data: ${date}`]);
   return json(200,{id,status:'Concluído',conclusao:date});
 }
 const pdfRoute=path.match(/^oficios\/(\d+)(?:\/(preparar|confirmar))?$/);
 if(pdfRoute){
   const id=Number(pdfRoute[1]), action=pdfRoute[2]||'consultar';
   const request=await one('SELECT id,secretaria_id,vereador_id FROM public.solicitacoes WHERE id=$1',[id]);
   if(!request)throw fail(404,'Solicitação não encontrada.');
   if(user.perfil==='VEREADOR'&&Number(request.vereador_id)!==Number(user.vereador_id))throw fail(404,'Solicitação não encontrada.');
   if(user.perfil==='SECRETARIA'&&Number(request.secretaria_id)!==Number(user.secretaria_id))throw fail(404,'Solicitação não encontrada.');
   if(action==='consultar'&&method==='GET'){
     const current=await one('SELECT id,caminho,nome_original,versao,criado_em FROM public.oficios_pdf WHERE solicitacao_id=$1 AND ativo=true ORDER BY id DESC LIMIT 1',[id]);
     if(!current)return json(200,{atual:null});
     const {data,error}=await storage().storage.from('oficios').createSignedUrl(current.caminho,120);
     if(error)throw fail(503,'Não foi possível abrir o PDF.');
     return json(200,{atual:{nome:current.nome_original,versao:current.versao,criado_em:current.criado_em,url:data.signedUrl}});
   }
   requireRole(user,'ADMIN','SECRETARIA');
   if(action==='preparar'&&method==='POST'){
     if(input.tipo!=='application/pdf'||!Number.isFinite(input.tamanho)||input.tamanho<=0||input.tamanho>10*1024*1024)throw fail(400,'Selecione um PDF válido de até 10 MB.');
     const filePath=`${id}/${crypto.randomUUID()}.pdf`;
     const {data,error}=await storage().storage.from('oficios').createSignedUploadUrl(filePath);
     if(error)throw fail(503,'Não foi possível autorizar o envio.');
     return json(200,{caminho:filePath,url:data.signedUrl});
   }
   if(action==='confirmar'&&method==='POST'){
     const filePath=trim(input.caminho), name=trim(input.nome);
     if(!new RegExp('^'+id+'/[0-9a-f-]{36}\\.pdf$','i').test(filePath)||!name||name.length>180)throw fail(400,'Documento inválido.');
     const {data,error}=await storage().storage.from('oficios').info(filePath);
     if(error||!data)throw fail(400,'O PDF ainda não foi enviado.');
     const client=await db().connect();
     try{
       await client.query('BEGIN');await client.query('SELECT pg_advisory_xact_lock($1)',[id]);
       const old=await client.query('SELECT COALESCE(MAX(versao),0) AS version FROM public.oficios_pdf WHERE solicitacao_id=$1',[id]);
       await client.query('UPDATE public.oficios_pdf SET ativo=false WHERE solicitacao_id=$1 AND ativo=true',[id]);
       await client.query('INSERT INTO public.oficios_pdf(solicitacao_id,caminho,nome_original,versao,criado_por) VALUES ($1,$2,$3,$4,$5)',[id,filePath,name,Number(old.rows[0].version)+1,user.id]);
       await client.query('COMMIT');
     }catch(err){await client.query('ROLLBACK');throw err;}finally{client.release();}
     return json(200,{ok:true});
   }
 }
 if(/^solicitacoes\/\d+\/status$/.test(path))throw fail(403,'A situação só pode ser alterada pelo registro da conclusão.');
 if(path.startsWith('importacao/csv/'))return importCsvData(path,user,method,input);
 if(path.startsWith('importacao/'))throw fail(410,'Importação XLSX desativada. Use um arquivo CSV.');
 throw fail(404,'Rota não encontrada.');
}
exports.handler=async function(event){try{return await handler(event)}catch(e){
 if(e.code==='23505')return json(409,{detail:'Registro duplicado. Verifique o login ou origem do registro.'});
 if(e instanceof SyntaxError)return json(400,{detail:'JSON inválido.'});
 const status=e.status||500;
 if(status===500)console.error('Erro interno:',e);
 return json(status,{detail:status===500?'Erro no servidor. Confira as variáveis e o banco.':e.message});
}};
