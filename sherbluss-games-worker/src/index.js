const ADMIN_UID = 'AwDFf16FsOg7u95ifzz8kvmJQIf2';
const FIREBASE_PROJECT = 'new-drama-e729b';
const CERT_URL = 'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Max-Age': '86400'
};
const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { ...CORS, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }
});
const fail = (message, status = 400) => json({ ok: false, error: message }, status);
const enc = new TextEncoder();
function decodeB64Url(s) {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4);
  return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
}
function readDerTlv(bytes, offset) {
  const start = offset;
  const tag = bytes[offset++];
  let length = bytes[offset++];
  if (length & 0x80) {
    const count = length & 0x7f;
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + bytes[offset++];
  }
  return { tag, start, content: offset, end: offset + length, length };
}
function certificateSpki(der) {
  const cert = readDerTlv(der, 0);
  const tbs = readDerTlv(der, cert.content);
  let p = tbs.content;
  if (der[p] === 0xa0) p = readDerTlv(der, p).end;
  // serial, signature, issuer, validity, subject; the next TLV is SubjectPublicKeyInfo.
  for (let i = 0; i < 5; i++) p = readDerTlv(der, p).end;
  const spki = readDerTlv(der, p);
  return der.slice(spki.start, spki.end);
}
let certCache = { expires: 0, value: null };
async function firebaseCerts() {
  if (certCache.value && certCache.expires > Date.now()) return certCache.value;
  const response = await fetch(CERT_URL);
  if (!response.ok) throw new Error('Não foi possível validar a sessão Firebase.');
  certCache.value = await response.json();
  certCache.expires = Date.now() + 45 * 60 * 1000;
  return certCache.value;
}
async function authenticate(request) {
  const token = (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
  if (!token) throw Object.assign(new Error('Entre na sua conta para continuar.'), { status: 401 });
  const parts = token.split('.');
  if (parts.length !== 3) throw Object.assign(new Error('Token Firebase inválido.'), { status: 401 });
  let header, claims;
  try {
    header = JSON.parse(new TextDecoder().decode(decodeB64Url(parts[0])));
    claims = JSON.parse(new TextDecoder().decode(decodeB64Url(parts[1])));
  } catch { throw Object.assign(new Error('Token Firebase inválido.'), { status: 401 }); }
  const now = Math.floor(Date.now() / 1000);
  if (header.alg !== 'RS256' || !header.kid || !Number.isFinite(claims.exp) || !Number.isFinite(claims.iat) || !Number.isFinite(claims.auth_time) || typeof claims.sub !== 'string' || claims.sub.length > 128 || claims.aud !== FIREBASE_PROJECT ||
      claims.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT}` || !claims.sub ||
      claims.exp <= now || claims.iat > now || claims.auth_time > now) {
    throw Object.assign(new Error('Sessão Firebase inválida ou expirada.'), { status: 401 });
  }
  const certs = await firebaseCerts();
  const pem = certs[header.kid];
  if (!pem) { certCache.expires = 0; throw Object.assign(new Error('Chave de sessão não reconhecida. Entre novamente.'), { status: 401 }); }
  const derB64 = pem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s/g, '');
  const der = Uint8Array.from(atob(derB64), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('spki', certificateSpki(der), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, decodeB64Url(parts[2]), enc.encode(parts[0] + '.' + parts[1]));
  if (!valid) throw Object.assign(new Error('Assinatura da sessão inválida.'), { status: 401 });
  return claims;
}
const isAdmin = user => user.sub === ADMIN_UID;
const id = () => crypto.randomUUID().replace(/-/g, '').slice(0, 10).toUpperCase();
const pick = list => list[Math.floor(Math.random() * list.length)];
const safeName = s => String(s || '').trim().slice(0, 70);
const safePublicHandle = value => {
  const name=String(value||'').trim();
  if(!name || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(name)) return '@participante';
  return (name.startsWith('@')?name:'@'+name).slice(0,40);
};
function inferArtistCategory(url) {
  const value=decodeURIComponent(String(url||'')).toLowerCase();
  if(value.includes('atriz asiatica')||value.includes('atrizes-asiaticas'))return 'atrizes-asiaticas';
  if(value.includes('atores asiaticos')||value.includes('atores-asiaticos'))return 'atores-asiaticos';
  if(value.includes('atriz ocidental')||value.includes('atrizes-ocidentais'))return 'atrizes-ocidentais';
  if(value.includes('ator ocidental')||value.includes('atores-ocidentais'))return 'atores-ocidentais';
  return null;
}
function parseParticipants(chatText, count, cardsEach = 5) {
  const lines = String(chatText || '').split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  if (lines.length < count) throw new Error(`Cole os nomes dos ${count} participantes, um por linha.`);
  const participants = lines.slice(0, count).map((line, i) => {
    const [rawName, rawUrls = '', rawNumbers = '', rawUttSrc = '', rawUttName = ''] = line.split('|');
    const urls = rawUrls.split(',').map(x => x.trim()).filter(Boolean).slice(0, cardsEach);
    const cardNumbers = rawNumbers.trim() ? rawNumbers.split(',').map(x => Number(x.trim())) : [];
    const uttFavoriteSrc=String(rawUttSrc||'').trim();
    const uttFavoriteName=String(rawUttName||'').trim();
    if(uttFavoriteSrc&&!/^https:\/\//i.test(uttFavoriteSrc))throw new Error(`URL do UTT inválida para ${rawName||`participante ${i+1}`}.`);
    if (urls.some(u => !/^https:\/\//i.test(u) && !/^\.\.?\//.test(u))) throw new Error(`URL de foto inválida para ${rawName || `participante ${i + 1}`}. Use endereço HTTPS.`);
    if (cardNumbers.length && (cardNumbers.length !== cardsEach || cardNumbers.some(n => !Number.isInteger(n) || n < 1 || n > count * cardsEach) || new Set(cardNumbers).size !== cardNumbers.length)) throw new Error(`Números de cartas inválidos para ${rawName || `participante ${i + 1}`}.`);
    return { id: `p${i + 1}`, name: safeName(rawName) || `Participante ${i + 1}`, photoUrls: urls, photoCategories: urls.map(inferArtistCategory), cardNumbers, uttFavoriteSrc, uttFavoriteName };
  }).map((p, i) => {
    if (!p.cardNumbers.length) p.cardNumbers = Array.from({ length: cardsEach }, (_, ci) => i * cardsEach + ci + 1);
    return p;
  });
  const assigned = participants.flatMap(p => p.cardNumbers);
  if (assigned.length !== count * cardsEach || assigned.some(n => !Number.isInteger(n) || n < 1 || n > count * cardsEach) || new Set(assigned).size !== assigned.length) {
    throw new Error('A distribuição precisa atribuir todos os números de carta uma única vez.');
  }
  return participants;
}
function multiplayerAllowedCardCounts(count){
  const allowed={2:[3,4,5],3:[3,4,5],4:[4,5],5:[3,4,5],6:[3,4,5],7:[2,3,4,5],8:[2,3,4,5],9:[2,3,4,5],10:[2,3,4],11:[2,3],12:[2,3],13:[2],14:[2,3],15:[2,3],16:[2],17:[2],18:[2],19:[2],20:[2],21:[2],22:[2]};
  return allowed[Number(count)]||[];
}
function cardsPerPlayer(count) {
  const allowed=multiplayerAllowedCardCounts(count);
  return allowed.includes(5)?5:(allowed[allowed.length-1]||2);
}
function makeCards(participants, cardCount = 5) {
  const cards=participants.flatMap((p, pi) => Array.from({ length: cardCount }, (_, ci) => ({
    number: Number(p.cardNumbers?.[ci] ?? (pi * cardCount + ci + 1)), ownerId: p.id, ownerName: p.name,
    imageUrl: p.photoUrls[ci] || null, artistCategory: p.photoCategories?.[ci] || inferArtistCategory(p.photoUrls[ci]),
    back: `./jogos/jogo-1/verso${((Number(p.cardNumbers?.[ci] ?? (pi * cardCount + ci + 1)) - 1) % 4) + 1}.png`,
    active: true, revealed: false, revealedRole: null
  })));
  for(const participant of participants){
    if(!participant.uttFavoriteSrc)continue;
    const owned=cards.filter(card=>card.ownerId===participant.id);
    if(!owned.length)continue;
    const uttCard=owned[Math.floor(Math.random()*owned.length)];
    uttCard.uttImageUrl=participant.uttFavoriteSrc;
    uttCard.uttName=participant.uttFavoriteName||'UTT';
    uttCard.isUttCard=true;
  }
  return cards;
}

function multiplayerRoleCounts(totalCards){const exact={45:[8,7],44:[7,5],42:[6,4],40:[6,4],39:[5,3],38:[5,3],36:[4,2],35:[4,2],34:[4,2],33:[3,2],32:[3,2],30:[3,2],28:[3,2],27:[3,2],26:[3,2],25:[3,2],24:[3,2],22:[3,2],21:[3,2],20:[3,2],18:[3,2],16:[3,2],15:[2,1],14:[2,1],12:[2,1],10:[2,1]};if(exact[totalCards])return{thieves:exact[totalCards][0],police:exact[totalCards][1]};if(totalCards>=16){const n=Object.keys(exact).map(Number).filter(x=>x<=totalCards).sort((a,b)=>b-a)[0];if(n)return{thieves:exact[n][0],police:exact[n][1]};}return totalCards>=6?{thieves:2,police:1}:{thieves:1,police:1};}
function assignMultiplayerRoles(cards,teamByOwner=null){
 const roles=Object.fromEntries(cards.map(c=>[c.number,'victim']));
 const counts=multiplayerRoleCounts(cards.length);
 const shuffled=cards.slice().sort(()=>Math.random()-.5);
 const owners=[...new Set(cards.map(c=>c.ownerId))];
 const thiefLimit=Math.max(0,owners.length-1);
 const targetThieves=Math.min(counts.thieves,thiefLimit);
 const thiefOwners=new Set(),thieves=[];
 for(const card of shuffled){
  if(thieves.length>=targetThieves)break;
  if(thiefOwners.has(card.ownerId))continue;
  thieves.push(card);thiefOwners.add(card.ownerId);
 }
 thieves.forEach(c=>roles[c.number]='thief');
 let pool=shuffled.filter(c=>roles[c.number]==='victim'&&!thiefOwners.has(c.ownerId));
 if(teamByOwner&&thieves.length){
  const teams=new Set(thieves.map(c=>teamByOwner[c.ownerId]).filter(Boolean));
  const other=pool.filter(c=>!teams.has(teamByOwner[c.ownerId]));
  if(other.length>=counts.police)pool=other;
 }
 pool.sort(()=>Math.random()-.5).slice(0,Math.min(counts.police,pool.length)).forEach(c=>roles[c.number]='police');
 return roles;
}
function reallocateMultiplayer(p){
 const survivors=p.cards.filter(c=>c.active);
 if(survivors.length<3||new Set(survivors.map(c=>c.ownerId)).size<2)return false;
 const teams=p.mode==='duo'?Object.fromEntries(p.participants.map(x=>[x.id,x.teamId])):null;
 p.roles=assignMultiplayerRoles(survivors,teams);
 p.marked=[];
 p.lastCorrectReporter=null;
 p.lastCorrectReporterOwner=null;
 p.events.push('Todos os ladrões foram capturados. Ladrões e policial foram realocados.');
 return true;
}

function assignRoles(cards, teamByOwner = null) {
  const eligible = [...cards];
  const thief = pick(eligible);
  const thiefTeam = teamByOwner ? teamByOwner[thief.ownerId] : null;
  const policeOptions = eligible.filter(c => c.ownerId !== thief.ownerId && (!teamByOwner || teamByOwner[c.ownerId] !== thiefTeam));
  if (!policeOptions.length) throw new Error('Não foi possível separar ladrão e policial em participantes/equipes diferentes.');
  const police = pick(policeOptions);
  const roles = Object.fromEntries(cards.map(c => [c.number, 'victim']));
  roles[thief.number] = 'thief'; roles[police.number] = 'police';
  return roles;
}
function setDuoWinner(p, winningRole, winningCardNo = null) {
  if (p.mode !== 'duo') return;
  const winningCard = p.cards.find(c => Number(c.number) === Number(winningCardNo)) || p.cards.find(c => p.roles[Number(c.number)] === winningRole);
  const winningTeamId = winningCard && p.participants.find(x => x.id === winningCard.ownerId)?.teamId;
  const team = (p.teams || []).find(t => t.id === winningTeamId);
  p.teamResult = { winnerTeamId: winningTeamId || null, winnerTeamName: team?.name || null, reason: winningRole === 'police' ? 'police-captured-thief' : 'thief-escaped' };
  p.events.push(team ? `${team.name} venceu a partida em dupla.` : 'Partida em dupla encerrada.');
}
function publicState(game) {
  const p = game.private;
  const isMultiplayer = p.publicHandleMode === true || game.mode === 'multiplayer';
  const includeHistory = isMultiplayer || p.useMultiplayerRules === true;
  const publicName = value => isMultiplayer ? safePublicHandle(value) : safeName(value);
  const activeOwnerIds = new Set(p.cards.filter(c => c.active).map(c => c.ownerId).filter(Boolean));
  const activeCardCount = p.cards.filter(c => c.active).length;
  const activeParticipantCount = p.participants.filter(x => activeOwnerIds.has(x.id)).length;
  const submittedCount = p.participants.filter(x => activeOwnerIds.has(x.id) && Array.isArray(p.pendingActions && p.pendingActions[x.id])).length;
  return {
    roomId: game.roomId, status: game.status, round: p.round, phase: p.phase,
    participantCount: p.participants.length, activeParticipantCount, activeCardCount, submittedCount,
    mode: p.mode || 'solo', teams: (p.teams || []).map(t => ({ id:t.id, name:t.name, members:(t.memberUids || []).map(uid => p.participants.find(x => x.id === uid)?.name || '@participante') })), teamResult: p.teamResult || null, victoryResult: p.victoryResult || null, podiumResult: p.podiumResult || [],
    hostUid: p.hostUid || null,
    participants: p.participants.map(x => ({ id: x.id, name: publicName(x.name), teamId:x.teamId || null, numbers: p.cards.filter(c => c.ownerId === x.id && c.active).map(c => Number(c.number)).sort((a,b)=>a-b), connected: x.connected !== false, active: activeOwnerIds.has(x.id),
      submitted: Boolean(p.pendingActions && Array.isArray(p.pendingActions[x.id]) && p.pendingActions[x.id].length === 3),
      actedLastRound: (p.lastRoundParticipantIds || []).includes(x.id) })),
    cards: p.cards.slice().sort((a,b)=>Number(a.number)-Number(b.number)).map(c => ({ number: c.number, ownerName: publicName(c.ownerName), back: c.back,
      imageUrl: c.revealed ? (c.uttImageUrl || c.imageUrl) : null, revealed: c.revealed, revealedRole: c.revealedRole,
      statusLabel: c.statusLabel || null,
      active: c.active, marked: (p.marked||[]).some(n=>Number(n)===Number(c.number)), artistCategory: c.artistCategory || null,
      ownerActedLastRound: (p.lastRoundParticipantIds || []).includes(c.ownerId) })),
    history: includeHistory ? (p.history || []) : undefined,
    pendingHistory: isMultiplayer ? Object.entries(p.pendingActions || {}).flatMap(([uid, actions]) => { const participant=p.participants.find(x=>x.id===uid); return Array.isArray(actions) ? actions.map(action=>{ const source=Number(action.source), target=Number(action.target), type=String(action.type||''); const symbol=type==='attack'?'#':type==='defense'?'*':'!'; return {round:Number(p.round||0),participantName:publicName(participant?.name||'Participante'),source,target,actionType:type,command:source+' > '+target+' '+symbol}; }) : []; }) : [],
    roundResults: p.roundResults || [], events: p.events.slice(-8), ranking: p.ranking || null,
    reveals: p.lastRevealAt && Date.now()-Number(p.lastRevealAt)<9000 ? (p.lastReveals||[]).map(r=>{const c=p.cards.find(x=>x.number===Number(r.cardNumber));return {...r,imageUrl:r.showActor&&c?c.imageUrl:null,artistCategory:c?.artistCategory||null};}) : []
  };
}
function parseActionLine(line) {
  const m = String(line).trim().match(/^(\d{1,3})\s*(?:>|→|-)\s*(\d{1,3})\s*(\*|🛡️?|#|⚔️?|!|⛓️?|ataque|atacar|attack|defesa|defender|defense|den[uú]ncia|denunciar|denunciation)$/i);
  if (!m) throw new Error(`Comando inválido: "${line}". Use: 06 > 18 #`);
  const raw = m[3].toLowerCase();
  const kind = raw === '*' || raw === '🛡' || raw === '🛡️' ? 'defesa' : raw === '#' || raw === '⚔' || raw === '⚔️' ? 'ataque' : raw === '!' || raw === '⛓' || raw === '⛓️' ? 'denuncia' : raw.normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  return { source: Number(m[1]), target: Number(m[2]), type: kind.startsWith('ata') || kind === 'attack' ? 'attack' : kind.startsWith('def') ? 'defense' : 'denunciation' };
}
function parseLiveRoundCommands(value) {
  const blocks = String(value || '').split(/\s*-\s*/);
  const actions = [];
  const commandPattern = /(\d{1,3})\s*>\s*(\d{1,3})\s*(#|⚔️?|\*|🛡️?|!|⛓️?|atacar|defender|denunciar)/gi;
  for (const block of blocks) {
    const matches = [...block.matchAll(commandPattern)];
    const remainder = block.replace(commandPattern, '').replace(/[\s,，]/g, '');
    if (!matches.length || remainder) {
      throw new Error('Comando inválido. Use número > número e #/atacar, */defender ou !/denunciar. Separe os participantes com hífen (-).');
    }
    for (const match of matches) {
      const action = match[3].toLowerCase();
      actions.push({
        source: Number(match[1]),
        target: Number(match[2]),
        type: action === '#' || action === '⚔' || action === '⚔️' || action === 'atacar' ? 'attack' : action === '*' || action === '🛡' || action === '🛡️' || action === 'defender' ? 'defense' : 'denunciation'
      });
    }
  }
  return actions;
}
function eliminate(card, role) {
  card.active = false; card.revealed = true; card.revealedRole = role;
}
function updateOwners(p) {
  for (const participant of p.participants) participant.active = p.cards.some(c => c.active && c.ownerId === participant.id);
}
function makeRanking(p, kind, thiefNo, policeNo, reporterNo, victimNo) {
  const thief = p.cards.find(c => c.number === thiefNo);
  const police = p.cards.find(c => c.number === policeNo);
  const allVictims = p.cards.filter(c => p.roles[Number(c.number)] === 'victim');
  let ordered;
  if (kind === 'special-denunciation') {
    const reporter = p.cards.find(c => c.number === reporterNo);
    const otherVictim = allVictims.find(c => c.number !== reporterNo);
    ordered = [reporter, police, otherVictim, thief];
  } else if (kind === 'thief-escape') {
    const eliminated = p.cards.find(c => c.number === victimNo);
    const survivor = allVictims.find(c => c.number !== victimNo && c.active);
    ordered = [thief, survivor || allVictims.find(c => c.number !== victimNo), police, eliminated];
  } else {
    const attackedVictim = p.cards.find(c => c.number === victimNo && c.number !== thiefNo && c.number !== policeNo);
    // If the thief attacked the police, the second place goes to the victim
    // with the last valid action in this round (red-marked victims still count).
    const lastContributorAction = [...(p.lastActions || [])].reverse().find(a =>
      p.roles[Number(a.source)] === 'victim' && Number(a.source) !== reporterNo && Number(a.source) !== thiefNo && Number(a.source) !== policeNo
    );
    const contributed = lastContributorAction && p.cards.find(c => c.number === Number(lastContributorAction.source));
    const second = attackedVictim || contributed || allVictims.find(c => c.active);
    const third = allVictims.find(c => c.number !== (second || {}).number);
    ordered = [police, second, third, thief];
  }
  const seen = new Set();
  p.ranking = ordered.filter(c => c && !seen.has(c.number) && seen.add(c.number)).map((c, i) => ({
    place: i + 1, card: c.number, participant: c.ownerName,
    role: p.roles[Number(c.number)] === 'thief' ? 'Ladrão' : p.roles[Number(c.number)] === 'police' ? 'Policial' : 'Vítima'
  }));
}
function reallocate(p) {
  const survivors = p.cards.filter(c => c.active);
  const eligible = survivors.filter(c => c.number !== undefined);
  const pairs = [];
  for (const a of eligible) for (const b of eligible) {
    if (a.number === b.number || a.ownerId === b.ownerId) continue;
    if (p.mode === 'duo') {
      const teamA = p.participants.find(x => x.id === a.ownerId)?.teamId;
      const teamB = p.participants.find(x => x.id === b.ownerId)?.teamId;
      if (!teamA || !teamB || teamA === teamB) continue;
    }
    pairs.push([a, b]);
  }
  if (!pairs.length) { p.events.push('Não há participantes elegíveis para realocar os papéis. A partida foi pausada.'); return false; }
  p.roles = Object.fromEntries(survivors.map(c => [c.number, 'victim']));
  const [thief, police] = pick(pairs);
  p.roles[thief.number] = 'thief'; p.roles[police.number] = 'police';
  p.marked = [];
  p.events.push('Ladrão e policial realocados.');
  return true;
}
async function ensureRoomPresenceTable(env) {
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS room_presence (room_id TEXT PRIMARY KEY, last_seen_ms INTEGER NOT NULL, closed INTEGER NOT NULL DEFAULT 0)').run();
}
async function loadGame(env, roomId, mode = 'live') {
  const row = await env.DB.prepare('SELECT room_id,status,private_state FROM games WHERE room_id=? AND mode=?').bind(roomId, mode).first();
  if (!row) return null;
  return { roomId: row.room_id, mode, status: row.status, private: JSON.parse(row.private_state || '{}') };
}
async function saveGame(env, game) {
  const pub = publicState(game);
  await env.DB.prepare('UPDATE games SET status=?,public_state=?,private_state=?,updated_at=CURRENT_TIMESTAMP WHERE room_id=?')
    .bind(game.status, JSON.stringify(pub), JSON.stringify(game.private), game.roomId).run();
}
async function adminGame(request, env, roomId) {
  const user = await authenticate(request);
  if (!isAdmin(user)) throw Object.assign(new Error('Somente a administração principal pode controlar esta Live.'), { status: 403 });
  const game = await loadGame(env, roomId);
  if (!game) throw Object.assign(new Error('Live não encontrada.'), { status: 404 });
  return game;
}
async function createLive(request, env) {
  const user = await authenticate(request);
  if (!isAdmin(user)) return fail('Somente a administração principal pode criar uma Live.', 403);
  const b = await request.json().catch(() => ({}));
  const count = Number(b.participantCount);
  const cardsEach=Number(b.cardsPerPlayer||cardsPerPlayer(count));
  if (!Number.isInteger(count) || count < 3 || count > 20) return fail('Escolha entre 3 e 20 participantes.');
  if(!multiplayerAllowedCardCounts(count).includes(cardsEach))return fail('Essa combinação de participantes e cartas não está disponível no Multiplayer.');
  const participants = parseParticipants(b.chatText, count, cardsEach);
  const cards = makeCards(participants, cardsEach);
  const roles = assignMultiplayerRoles(cards);
  const roomId = id();
  const priv = { mode:'solo', useMultiplayerRules:true, participants, cards, roles, round: 0, phase: 'normal', marked: [], events: ['Painel da Live criado.'], ranking: null, lastActions: [], roundResults: [], history: [], cardsPerPlayer: cardsEach, pendingActions:{}, performanceStats:{}, lastReveals: [], lastRevealAt: 0 };
  const game = { roomId, status: 'waiting', private: priv };
  const pub = publicState(game);
  await env.DB.prepare(`INSERT INTO games(room_id,mode,status,host_uid,participant_count,chat_text,public_state,private_state)
    VALUES(?,?,?,?,?,?,?,?)`).bind(roomId, 'live', 'waiting', user.sub, count, String(b.chatText || ''), JSON.stringify(pub), JSON.stringify(priv)).run();
  return json({ ok: true, roomId, participantCount: count, cards: cards.length }, 201);
}
const FIRESTORE_ROOT = `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT}/databases/(default)/documents`;

const GAME_AUTH_API = 'https://identitytoolkit.googleapis.com/v1';
let serviceTokenCache = { token: '', expires: 0 };
function b64url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
function utf8b64url(value) { return b64url(enc.encode(value)); }
function normalizeGameHandle(value) {
  const handle = String(value || '').trim().replace(/^@+/, '').toLowerCase();
  if (!/^[a-z0-9._]{3,20}$/.test(handle)) throw Object.assign(new Error('O @ deve ter de 3 a 20 caracteres: letras, números, ponto ou underline.'), { status: 400 });
  return handle;
}
function requireGameAuthConfig(env) {
  if (!env.GAME_FIREBASE_API_KEY) throw Object.assign(new Error('O Worker ainda não está configurado com GAME_FIREBASE_API_KEY.'), { status: 503 });
}
async function identityToolkit(env, method, body) {
  requireGameAuthConfig(env);
  const response = await fetch(GAME_AUTH_API + '/' + method + '?key=' + encodeURIComponent(env.GAME_FIREBASE_API_KEY), {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const code = data.error?.message || '';
    const messages = {
      EMAIL_EXISTS: 'Este e-mail já possui uma conta.',
      INVALID_EMAIL: 'E-mail inválido.',
      WEAK_PASSWORD: 'A senha precisa ter pelo menos 6 caracteres.',
      INVALID_LOGIN_CREDENTIALS: 'E-mail/@ ou senha incorretos.',
      EMAIL_NOT_FOUND: 'E-mail/@ ou senha incorretos.',
      INVALID_PASSWORD: 'E-mail/@ ou senha incorretos.',
      USER_DISABLED: 'Esta conta está desativada.'
    };
    throw Object.assign(new Error(messages[code] || 'Não foi possível concluir a autenticação.'), { status: code === 'EMAIL_EXISTS' ? 409 : 400 });
  }
  return data;
}
function privateKeyPemToDer(pem) {
  const clean = String(pem || '').replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g, '');
  if (!clean) throw new Error('FIREBASE_SERVICE_ACCOUNT_PRIVATE_KEY não configurada.');
  return Uint8Array.from(atob(clean), c => c.charCodeAt(0));
}
async function serviceAccountAccessToken(env) {
  if (serviceTokenCache.token && serviceTokenCache.expires > Date.now() + 60000) return serviceTokenCache.token;
  if (!env.FIREBASE_SERVICE_ACCOUNT_EMAIL || !env.FIREBASE_SERVICE_ACCOUNT_PRIVATE_KEY) {
    throw Object.assign(new Error('O Worker precisa das credenciais administrativas do Firebase para registrar a proteção da conta.'), { status: 503 });
  }
  const now = Math.floor(Date.now() / 1000);
  const header = utf8b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = utf8b64url(JSON.stringify({
    iss: env.FIREBASE_SERVICE_ACCOUNT_EMAIL,
    scope: 'https://www.googleapis.com/auth/datastore',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now, exp: now + 3600
  }));
  const unsigned = header + '.' + claim;
  const key = await crypto.subtle.importKey('pkcs8', privateKeyPemToDer(env.FIREBASE_SERVICE_ACCOUNT_PRIVATE_KEY), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(unsigned));
  const assertion = unsigned + '.' + b64url(new Uint8Array(signature));
  const response = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion })
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.access_token) throw Object.assign(new Error('Não foi possível obter acesso administrativo ao Firestore.'), { status: 503 });
  serviceTokenCache = { token: data.access_token, expires: Date.now() + Number(data.expires_in || 3600) * 1000 };
  return serviceTokenCache.token;
}
async function setGameOnlyMarker(env, uid) {
  const token = await serviceAccountAccessToken(env);
  const url = FIRESTORE_ROOT + '/game_only_accounts/' + encodeURIComponent(uid) + '?updateMask.fieldPaths=accountType&updateMask.fieldPaths=uid&updateMask.fieldPaths=createdAt';
  const response = await fetch(url, {
    method: 'PATCH',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify({ fields: {
      accountType: { stringValue: 'game_only' },
      uid: { stringValue: uid },
      createdAt: { timestampValue: new Date().toISOString() }
    } })
  });
  if (!response.ok) throw Object.assign(new Error('A conta foi criada, mas não foi possível registrar sua proteção no Firestore. Não entre nos recursos sociais até a configuração ser corrigida.'), { status: 503 });
}
async function deleteGameOnlyMarker(env, uid) {
  const token = await serviceAccountAccessToken(env);
  const response = await fetch(FIRESTORE_ROOT + '/game_only_accounts/' + encodeURIComponent(uid), {
    method: 'DELETE',
    headers: { Authorization: 'Bearer ' + token }
  });
  if (!response.ok && response.status !== 404) throw new Error('Não foi possível limpar o marcador incompleto da conta.');
}
async function ensureGameAccountsTable(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS game_accounts (uid TEXT PRIMARY KEY, email TEXT NOT NULL COLLATE NOCASE, handle TEXT NOT NULL, handle_lower TEXT NOT NULL UNIQUE, account_type TEXT NOT NULL CHECK(account_type IN ('game_only','social')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
  await env.DB.prepare('CREATE UNIQUE INDEX IF NOT EXISTS idx_game_accounts_email ON game_accounts(email COLLATE NOCASE)').run();
}
async function gameAccountByHandle(env, handleLower) {
  await ensureGameAccountsTable(env);
  return env.DB.prepare('SELECT uid,email,handle,handle_lower,account_type FROM game_accounts WHERE handle_lower=?').bind(handleLower).first();
}
async function gameAccountByEmail(env, email) {
  await ensureGameAccountsTable(env);
  return env.DB.prepare('SELECT uid,email,handle,handle_lower,account_type FROM game_accounts WHERE email=? COLLATE NOCASE').bind(String(email || '').trim()).first();
}

async function gameAccountByUid(env, uid) {
  await ensureGameAccountsTable(env);
  return env.DB.prepare('SELECT uid,email,handle,handle_lower,account_type FROM game_accounts WHERE uid=?').bind(uid).first();
}

async function legacyGameHandleOwner(env, handleLower) {
  const token = await serviceAccountAccessToken(env);
  const response = await fetch(FIRESTORE_ROOT + '/game_handles/' + encodeURIComponent(handleLower), {
    headers: { Authorization: 'Bearer ' + token }
  });
  if (response.status === 404) return null;
  if (!response.ok) throw Object.assign(new Error('Não foi possível confirmar se este @ já está reservado no cadastro antigo.'), { status: 503 });
  const data = await response.json();
  return data.fields?.uid?.stringValue || 'reserved';
}
async function gameOnlyMarkerExists(env, uid) {
  const token = await serviceAccountAccessToken(env);
  const response = await fetch(FIRESTORE_ROOT + '/game_only_accounts/' + encodeURIComponent(uid), {
    headers: { Authorization: 'Bearer ' + token }
  });
  if (response.status === 404) return false;
  if (!response.ok) throw Object.assign(new Error('Não foi possível confirmar o tipo seguro desta conta no Firestore.'), { status: 503 });
  return true;
}
async function gameAuthSession(request, env) {
  const user = await authenticate(request);
  const account = await gameAccountByUid(env, user.sub);
  const markerExists = await gameOnlyMarkerExists(env, user.sub);
  if (account?.account_type === 'game_only') {
    if (!markerExists) await setGameOnlyMarker(env, user.sub);
    return json({ ok: true, accountType: 'game_only', uid: user.sub, handle: account.handle || '' });
  }
  if (markerExists) return json({ ok: true, accountType: 'game_only', uid: user.sub, handle: account?.handle || '' });
  return json({ ok: true, accountType: 'social', uid: user.sub, handle: account?.handle || '' });
}
async function gameAuthSearchHandles(request, env) {
  const user = await authenticate(request);
  const term = String(new URL(request.url).searchParams.get('term') || '').trim().replace(/^@+/, '').toLowerCase();
  if (!/^[a-z0-9._]{2,20}$/.test(term)) return fail('Digite pelo menos 2 caracteres válidos para pesquisar.');
  await ensureGameAccountsTable(env);
  const result = await env.DB.prepare('SELECT uid,handle,handle_lower FROM game_accounts WHERE substr(handle_lower,1,?)=? AND uid<>? ORDER BY handle_lower LIMIT 12').bind(term.length, term, user.sub).all();
  return json({ ok: true, players: (result.results || []).map(row => ({ uid: row.uid, handle: row.handle, handleId: row.handle_lower })) });
}
async function gameAuthRegister(request, env) {
  const body = await request.json().catch(() => ({}));
  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');
  const handleLower = normalizeGameHandle(body.handle);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail('Informe um e-mail válido.');
  if (password.length < 6) return fail('A senha precisa ter pelo menos 6 caracteres.');
  await ensureGameAccountsTable(env);
  if (await gameAccountByHandle(env, handleLower)) return fail('Este @ já está em uso. Escolha outro.', 409);
  if (await legacyGameHandleOwner(env, handleLower)) return fail('Este @ já está reservado em um cadastro anterior. Escolha outro.', 409);
  if (await gameAccountByEmail(env, email)) return fail('Este e-mail já está vinculado a uma conta de jogos.', 409);
  const auth = await identityToolkit(env, 'accounts:signUp', { email, password, returnSecureToken: true });
  try {
    await env.DB.prepare("INSERT INTO game_accounts(uid,email,handle,handle_lower,account_type) VALUES(?,?,?,?, 'game_only')").bind(auth.localId, email, '@' + handleLower, handleLower).run();
    await setGameOnlyMarker(env, auth.localId);
  } catch (error) {
    // Se qualquer etapa falhar, não deixa uma conta Firebase órfã nem um @ reservado no D1.
    await env.DB.prepare('DELETE FROM game_accounts WHERE uid=?').bind(auth.localId).run().catch(() => {});
    await deleteGameOnlyMarker(env, auth.localId).catch(() => {});
    await identityToolkit(env, 'accounts:delete', { idToken: auth.idToken }).catch(() => {});
    throw error;
  }
  return json({ ok: true, uid: auth.localId, handle: '@' + handleLower, accountType: 'game_only', idToken: auth.idToken, refreshToken: auth.refreshToken, expiresIn: auth.expiresIn }, 201);
}
async function gameAuthLogin(request, env) {
  const body = await request.json().catch(() => ({}));
  const identifier = String(body.identifier || body.email || body.handle || '').trim();
  const password = String(body.password || '');
  if (!identifier || !password) return fail('Informe seu @ ou e-mail e a senha.');
  await ensureGameAccountsTable(env);
  let account;
  if (identifier.startsWith('@') || !identifier.includes('@')) account = await gameAccountByHandle(env, normalizeGameHandle(identifier));
  else account = await gameAccountByEmail(env, identifier.toLowerCase());
  if (!account || account.account_type !== 'game_only') return fail('E-mail/@ ou senha incorretos.', 401);
  const auth = await identityToolkit(env, 'accounts:signInWithPassword', { email: account.email, password, returnSecureToken: true });
  return json({ ok: true, uid: auth.localId, email: account.email, handle: account.handle, accountType: 'game_only', idToken: auth.idToken, refreshToken: auth.refreshToken, expiresIn: auth.expiresIn });
}
async function gameAuthRegisterHandle(request, env) {
  const user = await authenticate(request);
  const body = await request.json().catch(() => ({}));
  const handleLower = normalizeGameHandle(body.handle);
  await ensureGameAccountsTable(env);
  const existingUid = await env.DB.prepare('SELECT uid FROM game_accounts WHERE uid=?').bind(user.sub).first();
  if (existingUid) return fail('Esta conta já possui um @ de jogos registrado.', 409);
  const existingHandle = await gameAccountByHandle(env, handleLower);
  if (existingHandle && existingHandle.uid !== user.sub) return fail('Este @ já está em uso. Escolha outro.', 409);
  const legacyOwner = await legacyGameHandleOwner(env, handleLower);
  if (legacyOwner && legacyOwner !== user.sub) return fail('Este @ já está reservado em um cadastro anterior. Escolha outro.', 409);
  const email = String(user.email || '').trim().toLowerCase();
  if (!email) return fail('Não foi possível confirmar o e-mail desta conta autenticada.', 401);
  await env.DB.prepare("INSERT INTO game_accounts(uid,email,handle,handle_lower,account_type) VALUES(?,?,?,?,'social')").bind(user.sub, email, '@' + handleLower, handleLower).run();
  return json({ ok: true, uid: user.sub, handle: '@' + handleLower, accountType: 'social' }, 201);
}
async function gameAuthLookupHandle(request, env) {
  await authenticate(request);
  const handleLower = normalizeGameHandle(new URL(request.url).searchParams.get('handle'));
  const account = await gameAccountByHandle(env, handleLower);
  if (!account) return fail('Jogador não encontrado.', 404);
  return json({ ok: true, player: { uid: account.uid, handle: account.handle } });
}
async function gameAuthPasswordReset(request, env) {
  const body = await request.json().catch(() => ({}));
  const email = String(body.email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail('Informe um e-mail válido.');
  const account = await gameAccountByEmail(env, email);
  if (account?.account_type === 'game_only') await identityToolkit(env, 'accounts:sendOobCode', { requestType: 'PASSWORD_RESET', email });
  return json({ ok: true, message: 'Se existir uma conta de jogos vinculada a esse e-mail, as instruções de recuperação serão enviadas.' });
}

const SITE_ROOT = 'https://sher-bluss.vercel.app';
function firestoreValue(v) {
  if (!v) return null;
  if ('stringValue' in v) return v.stringValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return Number(v.doubleValue);
  if ('booleanValue' in v) return v.booleanValue;
  if ('timestampValue' in v) return v.timestampValue;
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(firestoreValue);
  if ('mapValue' in v) return firestoreFields(v.mapValue.fields || {});
  if ('nullValue' in v) return null;
  return null;
}
function firestoreFields(fields) {
  return Object.fromEntries(Object.entries(fields || {}).map(([k,v]) => [k, firestoreValue(v)]));
}
async function firestoreGet(token, path) {
  const r = await fetch(`${FIRESTORE_ROOT}/${path}`, { headers: { Authorization: `Bearer ${token}` } });
  if (!r.ok) throw Object.assign(new Error(r.status === 404 ? 'Sala não encontrada no Firestore.' : 'Não foi possível ler a sala no Firestore. Confira as regras publicadas.'), { status: r.status === 404 ? 404 : 403 });
  return r.json();
}
async function firestoreList(token, path) {
  const r = await fetch(`${FIRESTORE_ROOT}/${path}?pageSize=100`, { headers: { Authorization: `Bearer ${token}` } });
  if (!r.ok) throw Object.assign(new Error('Não foi possível ler os participantes no Firestore. Confira as regras publicadas.'), { status: 403 });
  const data = await r.json();
  return data.documents || [];
}
function firestoreToken(request) {
  return (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
}
function assetUrl(category, entry) {
  const folder = String(entry.folder || '');
  const resolvedCategory = String(entry.sourceCategory || entry.category || category);
  const categoryFolders = {'atrizes-asiaticas':'atriz asiatica','atores-asiaticos':'atores asiaticos','atrizes-ocidentais':'atriz ocidental','atores-ocidentais':'ator ocidental','idols':'','idols-exo':'','idols-suju':'','idols-bts':'','idols-blackpink':'','idols-outros-grupos':'','idols-solo-kpop-masculino':'','idols-solo-kpop-feminino':'','idols-solistas-pop':''};
  const mappedCategory = Object.prototype.hasOwnProperty.call(categoryFolders,resolvedCategory) ? categoryFolders[resolvedCategory] : resolvedCategory;
  const parts = ['jogos','jogo-1'];
  if (mappedCategory) parts.push(mappedCategory);
  if (folder) parts.push(folder.replace(/^\/+|\/+$/g, ''));
  parts.push(String(entry.file || entry.src || ''));
  return SITE_ROOT + '/' + parts.join('/').split('/').map((part, i) => i < 3 ? part : encodeURIComponent(part)).join('/');
}
async function startFirestoreRoom(request, env, roomId) {
  const user = await authenticate(request);
  const token = firestoreToken(request);
  const roomDoc = await firestoreGet(token, `sequestro_bias_rooms/${encodeURIComponent(roomId)}`);
  const room = firestoreFields(roomDoc.fields || {});
  if (room.hostUid !== user.sub) return fail('Somente o criador da sala pode iniciar a partida.', 403);
  if (room.status !== 'waiting') return fail('Esta sala não está mais aguardando o início.');
  const playerDocs = await firestoreList(token, `sequestro_bias_rooms/${encodeURIComponent(roomId)}/players`);
  const players = playerDocs.map(d => {
    const player = { uid: d.name.split('/').pop(), ...firestoreFields(d.fields || {}) };
    player.publicHandle = safePublicHandle(player.gameHandle || player.handle || player.displayName);
    return player;
  });
  const mode = room.mode === 'duo' ? 'duo' : 'solo';
  let teams = [];
  if (mode === 'duo') {
    const maxPlayers = Number(room.maxPlayers);
    if (![4,6,8,10,12,14].includes(maxPlayers) || players.length !== maxPlayers) return fail('No modo em dupla, escolha uma sala completa com 4, 6, 8, 10, 12 ou 14 participantes.');
    const counts = new Map();
    for (const player of players) {
      const teamId = String(player.teamId || '');
      if (!/^team[1-7]$/.test(teamId) || Number(teamId.slice(4)) > maxPlayers / 2) return fail('Há participante sem equipe válida. Cada equipe precisa ter exatamente duas pessoas.');
      counts.set(teamId, (counts.get(teamId) || 0) + 1);
    }
    if (counts.size !== maxPlayers / 2 || Array.from(counts.values()).some(count => count !== 2)) return fail('Cada equipe precisa ter exatamente duas pessoas antes de iniciar.');
    if (players.some(player => !player.gameHandle || !player.gameHandleLower)) return fail('Todos precisam cadastrar o @ exclusivo do jogo antes de iniciar a partida em dupla.');
    for (const player of players) {
      const registered = await gameAccountByUid(env, player.uid);
      if (!registered || registered.handle_lower !== player.gameHandleLower || registered.handle !== player.gameHandle) {
        return fail(`O @ exclusivo de ${player.publicHandle} não corresponde à conta autenticada. Volte à sala e atualize o cadastro.`);
      }
    }
    teams = Array.from(counts.keys()).sort((a,b)=>Number(a.slice(4))-Number(b.slice(4))).map(teamId=>({
      id:teamId,name:`Equipe ${teamId.slice(4)}`,memberUids:players.filter(p=>p.teamId===teamId).map(p=>p.uid)
    }));
  }
  if (players.length < Math.max(3, Number(room.minPlayers || 3))) return fail('São necessários pelo menos 3 participantes.');
  if (players.length > Number(room.maxPlayers || 20)) return fail('A sala ultrapassou o limite de participantes.');
  const cardCount=Number(room.cardsPerPlayer||cardsPerPlayer(players.length));
  if(players.length!==Number(room.maxPlayers||players.length))return fail('A sala precisa estar completa antes de iniciar.');
  if(!Number.isInteger(cardCount)||!multiplayerAllowedCardCounts(players.length).includes(cardCount))return fail('Essa combinação de participantes e cartas não está disponível.');
  if (players.some(p => p.ready !== true || !Array.isArray(p.selectedNumbers) || p.selectedNumbers.length !== cardCount)) return fail(`Todos os participantes precisam confirmar ${cardCount} números.`);
  if (players.some(p => !String(p.uttFavoriteName || '').trim() || !String(p.uttFavoriteSrc || '').trim())) return fail('Todos os participantes precisam escolher seu UTT antes de iniciar.');
  const normalizedUtts = players.map(p => String(p.uttFavoriteName || '').trim().normalize('NFKC').toLocaleLowerCase());
  if (new Set(normalizedUtts).size !== normalizedUtts.length) return fail('O mesmo UTT não pode ser escolhido por duas pessoas nesta sala.');
  const allNumbers = players.flatMap(p => p.selectedNumbers.map(Number));
  const maxNumber = players.length * cardCount;
  if (allNumbers.some(n => !Number.isInteger(n) || n < 1 || n > maxNumber) || new Set(allNumbers).size !== allNumbers.length) return fail('Há números inválidos ou repetidos entre os participantes. Atualize a sala e confirme os números novamente.');
  const category = String(room.category || '');
  if (!['atores-asiaticos','atrizes-asiaticas','atores-ocidentais','atrizes-ocidentais','geral-misto','geral-asiaticos','geral-ocidentais','idols','idols-confronto','idols-bts','idols-suju','idols-exo','idols-blackpink','idols-outros-grupos','idols-solo-kpop-masculino','idols-solo-kpop-feminino','idols-solistas-pop','anime'].includes(category)) return fail('Categoria de artistas da sala inválida.');
  const manifestResponse = await fetch(`${SITE_ROOT}/jogos/jogo-1/manifest.json`, { cf: { cacheTtl: 300 } });
  if (!manifestResponse.ok) return fail('Não consegui carregar o manifesto de artistas do SherBluss.');
  const manifest = await manifestResponse.json();
  const includeMini = String(room.gameVersion || '') === '1.0-mini';
  const idolFightAllowed=['idols-exo','idols-suju','idols-bts','idols-blackpink','idols-outros-grupos'];
  const categoryKeys = category === 'geral-misto' ? (manifest.generalCategories || ['atores-asiaticos','idols']) : category === 'geral-asiaticos' ? ['atores-asiaticos','atrizes-asiaticas'] : category === 'geral-ocidentais' ? ['atores-ocidentais','atrizes-ocidentais'] : category === 'idols-confronto' ? String(room.categoryFilter||'').split(',').map(x=>x.trim()).filter(x=>idolFightAllowed.includes(x)) : [category];
  if(category==='idols-confronto'&&categoryKeys.length<1)return fail('Escolha pelo menos um grupo de idols para este confronto.');
  const categoryFilter = String(room.categoryFilter || '').trim().toLowerCase();
  const makePool = (sourceKeys, filterValue='') => {
    let result = sourceKeys.flatMap(sourceCategory => (manifest.categories?.[sourceCategory] || []).map(entry => ({...entry, sourceCategory}))).filter(x => includeMini || !x.miniDrama);
    if(filterValue){
      const knownAnime=new Set((manifest.animeTitles||[]).map(title=>String(title).toLowerCase()));
      result=result.filter(entry=>{
        if(filterValue==='__other__')return category==='anime'&&!knownAnime.has(String(entry.name||'').toLowerCase());
        if(filterValue==='outras franquias')return !!entry.franchise&&!['marvel','dc'].includes(String(entry.franchise).toLowerCase());
        const values=[entry.name,entry.group,entry.franchise,entry.category,entry.studio,...(Array.isArray(entry.tags)?entry.tags:[])].filter(Boolean).map(value=>String(value).toLowerCase());
        return values.some(value=>value===filterValue||value.includes(filterValue));
      });
    }
    return result;
  };
  const defaultPool=makePool(categoryKeys,category==='idols-confronto'?'':categoryFilter);
  const cards = [];
  for (const player of players) {
    const playerGroup=String(player.selectedIdolGroup||((player.uid===room.hostUid&&idolFightAllowed.includes(category))?category:''));
    const isIdolRoom=category==='idols'||category==='idols-confronto'||idolFightAllowed.includes(category);
    let playerCategoryKeys=categoryKeys;
    if(isIdolRoom){
      if(idolFightAllowed.includes(playerGroup))playerCategoryKeys=[playerGroup];
      else if(category==='idols-confronto'&&categoryKeys.length)playerCategoryKeys=[categoryKeys[0]];
      else return fail(`${player.publicHandle||'Um participante'} precisa escolher o grupo que vai desafiar antes de iniciar.`);
    }
    const pool=isIdolRoom?makePool(playerCategoryKeys,''):defaultPool;
    if(pool.length<cardCount)return fail(`O grupo ${playerGroup||category} tem apenas ${pool.length} imagens disponíveis, mas cada participante precisa de ${cardCount}. Confira o manifesto antes de iniciar.`);
    // Cada participante recebe imagens distintas dentro da própria mão; entre participantes,
    // o mesmo integrante/foto pode aparecer novamente sem exigir duplicação do acervo.
    const shuffled = pool.slice().sort(() => Math.random() - 0.5);
    const nums = player.selectedNumbers.map(Number);
    for (let i = 0; i < nums.length; i++) {
      const artist = shuffled[i];
      cards.push({ number: nums[i], ownerId: player.uid, ownerName: player.publicHandle || '@participante', imageUrl: assetUrl(isIdolRoom?playerGroup:category, artist), artistCategory:artist.sourceCategory||artist.category||(isIdolRoom?playerGroup:category), back: `${SITE_ROOT}/jogos/jogo-1/verso${((nums[i]-1)%4)+1}.png`, active: true, revealed: false, revealedRole: null });
    }
  }
  cards.sort((a,b) => a.number-b.number);
  const teamByOwner = mode === 'duo' ? Object.fromEntries(players.map(p=>[p.uid,p.teamId])) : null;
  const roles = assignMultiplayerRoles(cards, teamByOwner);
  const priv = { mode, teams, teamResult:null, participants: players.map(p => ({ id:p.uid, name:p.publicHandle||'@participante', teamId:p.teamId||null, active:true, connected:true, lastSeenAt:Date.now() })), cards, roles, round:0, phase:'normal', marked:[], events:['Partida multiplayer iniciada.'], ranking:null, lastActions:[], history:[], pendingActions:{}, lastRoundParticipantIds:[], hostUid:user.sub, publicHandleMode:true };
  const game = { roomId, status:'active', private:priv };
  const pub = publicState(game);
  try {
    await env.DB.prepare(`INSERT INTO games(room_id,mode,status,host_uid,participant_count,chat_text,public_state,private_state) VALUES(?,?,?,?,?,?,?,?)`)
      .bind(roomId,'multiplayer','active',user.sub,players.length,'',JSON.stringify(pub),JSON.stringify(priv)).run();
  } catch (e) {
    if (String(e.message || '').includes('UNIQUE')) return fail('Esta sala já tem uma partida iniciada.');
    throw e;
  }
  return json({ ok:true, roomId, status:'active', message:'Partida iniciada. As cartas permanecem fechadas até serem reveladas.', public:pub }, 201);
}
async function submitRound(request, env, roomId) {
  const game = await adminGame(request, env, roomId);
  const b = await request.json().catch(() => ({}));
  let lines;
  if (Array.isArray(b.actions)) {
    lines = b.actions.flatMap(x => typeof x === 'string' ? parseLiveRoundCommands(x) : [x]);
  } else {
    lines = parseLiveRoundCommands(String(b.commands || ''));
  }
  return processRound(game, env, roomId, lines, ADMIN_UID);
}
async function submitMultiplayerActions(request, env, roomId) {
  const user = await authenticate(request);
  const game = await loadGame(env, roomId, 'multiplayer');
  if (!game) return fail('Partida multiplayer não encontrada.', 404);
  const p = game.private;
  const participant=p.participants.find(x=>x.id===user.sub);
  if (!participant) return fail('Você não participa desta partida.', 403);
  participant.connected=true;participant.lastSeenAt=Date.now();p.lastAllDisconnectedAt=null;
  if (game.status === 'finished') return fail('A partida já terminou.');
  if (game.status === 'paused') return fail('A partida está pausada.');
  const b = await request.json().catch(() => ({}));
  const lines = Array.isArray(b.actions) ? b.actions : String(b.commands || '').split(/[，,\r\n]+/).map(x => x.trim()).filter(Boolean);
  if (!lines.length) return fail('Escreva suas ações antes de enviar.');
  let actions;
  try { actions = lines.map(x => typeof x === 'string' ? parseActionLine(x) : x); }
  catch (error) { return fail(error.message || 'Formato de jogada inválido.'); }
  const ownCards = p.cards.filter(c => c.active && c.ownerId === user.sub);
  const ownNumbers = new Set(ownCards.map(c => Number(c.number)));
  const existing=Array.isArray(p.pendingActions?.[user.sub])?p.pendingActions[user.sub]:[];
  if(existing.length+actions.length>3)return fail('Você já registrou os três comandos desta rodada.');
  const combined=[...existing,...actions];
  const actionTypes=new Set(combined.map(a=>a.type));
  if(actionTypes.size!==combined.length)return fail('Cada comando deve ser diferente: envie um ataque (#), uma defesa (*) e uma denúncia (!), um por vez.');
  if(combined.some(a=>!ownNumbers.has(Number(a.source))))return fail('Cada comando precisa partir de uma das suas cartas ativas.');
  for (const a of actions) {
    const source = p.cards.find(c => Number(c.number) === Number(a.source));
    const target = p.cards.find(c => Number(c.number) === Number(a.target));
    if (!source || !ownNumbers.has(Number(a.source))) return fail('A carta de origem precisa ser uma das suas cartas ativas.');
    if (!target || !target.active) return fail('Escolha uma carta-alvo que ainda esteja na partida.');
    if (target.ownerId===user.sub && a.type!=='defense') return fail('Ataque (#) e denúncia (!) precisam mirar números de outros participantes. Só a defesa (*) pode mirar uma das suas cartas.');
    if (!['attack','defense','denunciation'].includes(a.type)) return fail('Tipo de ação inválido.');
  }
  p.pendingActions = p.pendingActions || {};
  p.pendingActions[user.sub] = combined;
  await saveGame(env, game);
  const activeParticipants = p.participants.filter(x => p.cards.some(c => c.active && c.ownerId === x.id));
  const submittedCount = activeParticipants.filter(x => Array.isArray(p.pendingActions[x.id]) && p.pendingActions[x.id].length===3).length;
  return json({ok:true,submitted:combined.length===3,actionCount:combined.length,submittedCount,participantCount:activeParticipants.length,allSubmitted:submittedCount===activeParticipants.length});
}
async function resolveMultiplayerRound(request, env, roomId) {
  const user = await authenticate(request);
  const game = await loadGame(env, roomId, 'multiplayer');
  if (!game) return fail('Partida multiplayer não encontrada.', 404);
  const p = game.private;
  if (p.hostUid !== user.sub) return fail('Somente a anfitriã pode confirmar a resolução da rodada.', 403);
  if (game.status === 'finished' || game.status === 'paused') return fail('Esta partida não pode avançar agora.');
  const activeParticipants = p.participants.filter(x => p.cards.some(c => c.active && c.ownerId === x.id));
  const pending = p.pendingActions || {};
  if(activeParticipants.some(x=>!Array.isArray(pending[x.id])||pending[x.id].length!==3))return fail('Ainda faltam os três comandos de todos os participantes ativos.');
  const actions = activeParticipants.flatMap(x => pending[x.id]);
  if (!actions.length) return fail('Não há jogadas para resolver.');
  return processRound(game, env, roomId, actions, user.sub);
}

function buildMultiplayerPodium(p,role){
 const stats=p.performanceStats||{},groups=new Map();
 const roleLabel=role==='thief'?'Sequestrador':role==='police'?'Policial':'Vítima';
 for(const card of p.cards.filter(c=>c.active&&(p.roles[Number(c.number)]||'victim')===role)){
  const owner=p.participants.find(x=>x.id===card.ownerId);if(!owner)continue;
  const current=groups.get(owner.id)||{owner,cards:[],captures:0,sequestrations:0,defenses:0};
  current.cards.push(card);
  const score=stats[owner.id]||{};
  current.captures=Number(score.captures||0);current.sequestrations=Number(score.sequestrations||0);current.defenses=Number(score.defenses||0);
  groups.set(owner.id,current);
 }
 const rows=[...groups.values()],metric=role==='police'?'captures':role==='thief'?'sequestrations':'defenses';
 rows.sort((a,b)=>(b[metric]-a[metric])||(role==='police'?b.defenses-a.defenses:0)||((b.captures+b.sequestrations+b.defenses)-(a.captures+a.sequestrations+a.defenses))||a.owner.id.localeCompare(b.owner.id));
 return rows.slice(0,3).map((row,index)=>({
  place:index+1,cardNumber:Number(row.cards[0].number),role,roleLabel,
  participantLabel:'Participante '+(p.participants.findIndex(x=>x.id===row.owner.id)+1),
  handle:safePublicHandle(row.owner.name),
  captures:row.captures,sequestrations:row.sequestrations,defenses:row.defenses,
  achievement:role==='police'?(row.captures+' prisões'+(row.defenses?' · '+row.defenses+' defesas':'')):role==='thief'?(row.sequestrations+' sequestros bem-sucedidos'):(row.defenses+' vítimas defendidas')
 }));
}
function finishMultiplayerVictory(game,p,role,reason){
 game.status='finished';p.phase='finished';
 p.victoryResult={role,winner:role==='thief'?'Ladrões':role==='police'?'Policiais':'Vítimas',reason,round:Number(p.round||0)};
 p.podiumResult=buildMultiplayerPodium(p,role);
 p.events.push('Vitória dos '+(role==='thief'?'ladrões':role==='police'?'policiais':'vítimas')+'.');
 for(const c of p.cards)if(!c.revealed){c.revealed=true;c.revealedRole=p.roles[Number(c.number)]||'victim';}
}
function resolveMultiplayerFinal(game,p,finalPhase,caught,stolen,thieves,police,actions){
 if(!finalPhase||game.status==='finished')return false;
 const active=p.cards.filter(c=>c.active),counts={thief:0,police:0,victim:0};
 for(const c of active)counts[p.roles[Number(c.number)]||'victim']++;
 const entries=Object.entries(counts).sort((a,b)=>b[1]-a[1]);
 const top=entries[0]?.[1]||0,leaders=entries.filter(x=>x[1]===top&&top>0).map(x=>x[0]);
 if(leaders.length===1){
  finishMultiplayerVictory(game,p,leaders[0],'majority-of-final-cards');
  return true;
 }
 // Em empate, prevalece o último acontecimento decisivo registrado na rodada.
 const balancedOneEach=active.length===3&&counts.thief===1&&counts.police===1&&counts.victim===1;
 const decisive=[...(p.roundResults||[])].reverse().find(x=>x.type==='police-capture'||x.type==='thief-attack-success')||(!balancedOneEach?[...(p.history||[])].reverse().find(x=>x.resultType==='police-capture'||x.resultType==='thief-attack-success'):null);
 if(decisive){
  const role=decisive.type==='police-capture'?'police':'thief';
  finishMultiplayerVictory(game,p,role,'last-decisive-event');
  return true;
 }
 // Mantém os gatilhos antigos quando a distribuição equilibrada não produz maioria nem desempate decisivo.
 if(caught.length){
  finishMultiplayerVictory(game,p,'police','existing-police-capture-rule');
  return true;
 }
 if(stolen.length){
  const thiefAction=(actions||[]).find(a=>p.roles[Number(a.source)]==='thief');
  if(thiefAction){finishMultiplayerVictory(game,p,'thief','existing-thief-escape-rule');return true;}
 }
 return false;
}
async function processMultiplayerRound(game,env,roomId,lines,actorUid){
 if(game.status==='closed')return fail('Esta sala foi encerrada.');if(game.status==='finished')return fail('A partida já terminou.');if(game.status==='paused')return fail('A partida está pausada porque não há participantes elegíveis para realocar os papéis.');if(!lines.length)return fail('Cole os comandos da rodada.');
 const p=game.private,actions=lines.map(x=>typeof x==='string'?parseActionLine(x):x),active=p.cards.filter(c=>c.active);p.performanceStats=p.performanceStats||{};const addPerformance=(ownerId,key)=>{if(!ownerId)return;const row=p.performanceStats[ownerId]||(p.performanceStats[ownerId]={captures:0,sequestrations:0,defenses:0});row[key]=Number(row[key]||0)+1;};const activeParticipants=p.participants.filter(owner=>active.some(c=>c.ownerId===owner.id));
 const finalPhase=p.phase==='final';
 for(const a of actions){const s=p.cards.find(c=>Number(c.number)===Number(a.source)),t=p.cards.find(c=>Number(c.number)===Number(a.target));if(!s||!s.active)return fail('A carta de origem precisa ser uma das suas cartas ativas.');if(!t||!t.active)return fail('Escolha uma carta-alvo que ainda esteja na partida.');if(!['attack','defense','denunciation'].includes(a.type))return fail('Tipo de ação inválido.');if(Number(s.number)===Number(t.number)&&a.type!=='defense')return fail('Uma carta só pode mirar nela mesma usando defesa (*).');if(s.ownerId===t.ownerId&&a.type!=='defense')return fail('Ataque (#) e denúncia (!) precisam mirar cartas de outros participantes.');}
 if(finalPhase&&game.mode==='live'&&p.useMultiplayerRules===true){
  if(actions.length!==active.length)return fail('Na fase final, cada carta ativa precisa realizar exatamente uma ação.');
  for(const card of active){const cardActions=actions.filter(a=>Number(a.source)===Number(card.number));if(cardActions.length!==1)return fail(`Carta ${card.number}: envie exatamente uma ação nesta rodada final.`);}
 }else{
  for(const owner of activeParticipants){const ownerCards=new Set(active.filter(c=>c.ownerId===owner.id).map(c=>Number(c.number)));const ownerActions=actions.filter(a=>ownerCards.has(Number(a.source)));const types=ownerActions.map(a=>a.type).sort().join(',');if(ownerActions.length!==3||types!=='attack,defense,denunciation')return fail(`${owner.name||'Participante'}: são necessários exatamente três comandos — um ataque, uma defesa e uma denúncia.`);}
  if(actions.length!==activeParticipants.length*3)return fail('A rodada contém comandos a mais ou a menos.');
 }
 if(game.status==='waiting')game.status='active';p.round=Number(p.round||0)+1;if(p.lastCorrectReportRound&&p.round>Number(p.lastCorrectReportRound)+1){p.lastCorrectReporter=null;p.lastCorrectReporterOwner=null;p.lastCorrectThiefNumber=null;p.lastCorrectReportRound=0;}p.lastActions=actions;p.roundResults=[];p.lastRoundParticipantIds=[...new Set(actions.map(a=>p.cards.find(c=>Number(c.number)===Number(a.source))?.ownerId).filter(Boolean))];p.pendingActions={};
 const roles=p.roles||{},reveals=[],thieves=active.filter(c=>roles[c.number]==='thief'),police=active.filter(c=>roles[c.number]==='police');if(!thieves.length||!police.length)return fail('Papéis secretos inconsistentes; a rodada não foi processada.');
 const thiefSet=new Set(thieves.map(c=>Number(c.number))),reports=actions.filter(a=>a.type==='denunciation'&&thiefSet.has(Number(a.target))&&roles[Number(a.source)]==='victim');
 if(reports.length){const report=reports[0],reporter=report.source,reportedThief=Number(report.target),reporterCard=p.cards.find(c=>Number(c.number)===Number(reporter)),others=active.filter(c=>roles[c.number]==='victim'&&Number(c.number)!==Number(reporter)).sort(()=>Math.random()-.5),decoyCount=2,marked=[reportedThief,...others.slice(0,decoyCount).map(c=>Number(c.number))];p.marked=[...new Set([...(p.marked||[]),...marked])];p.events.push(`Denúncia correta: 1 ladrão verdadeiro e ${marked.length-1} vítima(s) de disfarce marcados em vermelho.`);p.lastCorrectReporter=Number(reporter);p.lastCorrectReporterOwner=reporterCard?.ownerId||null;p.lastCorrectThiefNumber=reportedThief;p.lastCorrectReportRound=p.round;for(const r of reports)p.roundResults.push({type:'denunciation-correct',source:Number(r.source),target:Number(r.target),marked:p.marked.slice()});}
 const defended=new Set(actions.filter(a=>a.type==='defense'&&roles[Number(a.source)]==='police'&&roles[Number(a.target)]!=='thief').map(a=>Number(a.target))),attacks=actions.filter(a=>a.type==='attack');let caught=[],policeHit=null,stolen=[];
 for(const a of attacks){const s=p.cards.find(c=>Number(c.number)===Number(a.source)),t=p.cards.find(c=>Number(c.number)===Number(a.target));if(!s?.active||!t?.active)continue;if(roles[Number(a.source)]==='police'){if(roles[Number(a.target)]==='thief'){eliminate(t,'thief');t.statusLabel='PRESO';caught.push(t);addPerformance(s.ownerId,'captures');policeHit=policeHit||s;p.events.push({type:'police-capture',round:p.round,message:'PRESO',statusLabel:'PRESO'});p.roundResults.push({type:'police-capture',source:Number(s.number),target:Number(t.number)});reveals.push({cardNumber:Number(t.number),resultType:'attackFailed',showActor:true,returnFaceDown:false});}continue;}if(roles[Number(a.source)]!=='thief')continue;if(roles[t.number]==='police'){eliminate(s,'thief');s.statusLabel='PRESO';caught.push(s);addPerformance(t.ownerId,'captures');policeHit=policeHit||t;p.events.push({type:'police-capture',round:p.round,message:'PRESO',statusLabel:'PRESO'});p.roundResults.push({type:'police-capture',source:Number(s.number),target:Number(t.number)});reveals.push({cardNumber:Number(s.number),resultType:'attackFailed',showActor:true,returnFaceDown:false});}else if(defended.has(Number(t.number))){for(const defender of actions.filter(x=>x.type==='defense'&&Number(x.target)===Number(t.number))){const defenderCard=p.cards.find(c=>Number(c.number)===Number(defender.source));addPerformance(defenderCard?.ownerId,'defenses');}p.roundResults.push({type:'protection',source:null,target:Number(t.number)});reveals.push({cardNumber:Number(t.number),resultType:'protection',showActor:false,returnFaceDown:true});p.events.push('A vítima estava protegida pelo policial.');continue;}else if(roles[t.number]==='victim'){p.stolenCardsByOwner=p.stolenCardsByOwner||{};p.stolenCardsByOwner[t.ownerId]=Number(t.number);eliminate(t,'victim');t.statusLabel='SEQUESTRADO';stolen.push(t);addPerformance(s.ownerId,'sequestrations');p.events.push({type:'thief-attack-success',round:p.round,message:'SEQUESTRADO',statusLabel:'SEQUESTRADO'});p.roundResults.push({type:'thief-attack-success',source:Number(s.number),target:Number(t.number)});reveals.push({cardNumber:Number(t.number),resultType:'sequesterSuccess',showActor:true,returnFaceDown:false});}}
 updateOwners(p);if(caught.length){const confirmedNextRound=Number(p.lastCorrectReportRound||0)>0&&Number(p.round)===Number(p.lastCorrectReportRound)+1&&caught.some(c=>Number(c.number)===Number(p.lastCorrectThiefNumber));const owner=confirmedNextRound?p.lastCorrectReporterOwner:null,lost=owner?p.stolenCardsByOwner?.[owner]:null;let recovered=false;if(lost){const c=p.cards.find(x=>Number(x.number)===Number(lost));if(c){c.active=true;c.revealed=true;c.revealedRole='victim';c.statusLabel=null;p.stolenCardsByOwner[owner]=null;recovered=true;reveals.push({cardNumber:Number(c.number),resultType:'recovery',showActor:true,returnFaceDown:false});p.roundResults.push({type:'denunciation-recovery',source:Number(p.lastCorrectReporter||0),target:Number(c.number)});}}updateOwners(p);if(recovered){p.events.push('Denúncia correta confirmada na rodada seguinte: carta recuperada.');p.lastCorrectReporterOwner=null;}else{p.events.push('A denúncia não gerou recuperação nesta rodada.');p.lastCorrectReporter=null;p.lastCorrectReporterOwner=null;p.lastCorrectThiefNumber=null;p.lastCorrectReportRound=0;}
 const allThievesCaptured=caught.length===thieves.length&&thieves.length>0;
 if(allThievesCaptured&&p.cards.filter(c=>c.active).length>4){
  // A carta policial só recebe REALOCADO quando todos os ladrões desta distribuição forem presos.
  for(const policeCard of p.cards.filter(c=>c.active&&roles[Number(c.number)]==='police')){policeCard.revealed=true;policeCard.statusLabel='REALOCADO';}
  if(!reallocateMultiplayer(p))game.status='paused';
 }else if(allThievesCaptured){
  const thief=caught[caught.length-1],pol=policeHit||police[0];
  makeRanking(p,p.lastCorrectReporter?'special-denunciation':'police-capture',Number(thief.number),Number(pol.number),p.lastCorrectReporter,p.marked.find(n=>n!==thief.number&&n!==pol.number));
  setDuoWinner(p,'police',Number(pol.number));
  if(!finalPhase)finishMultiplayerVictory(game,p,'police','all-thieves-captured');
 }}
 else if(stolen.length&&finalPhase){const thief=attacks.filter(a=>roles[Number(a.source)]==='thief').map(a=>p.cards.find(c=>Number(c.number)===Number(a.source))).find(Boolean),pol=police[0];makeRanking(p,'thief-escape',Number(thief?.number||thieves[0].number),Number(pol.number),null,Number(stolen[0].number));setDuoWinner(p,'thief',Number(thief?.number||thieves[0].number));}
 if(game.status!=='finished'&&finalPhase)resolveMultiplayerFinal(game,p,finalPhase,caught,stolen,thieves,police,actions);
 const round=Number(p.round||0),history=actions.map(a=>{const s=p.cards.find(c=>Number(c.number)===Number(a.source)),owner=p.participants.find(x=>x.id===s?.ownerId),type=String(a.type||''),symbol=type==='attack'?'#':type==='defense'?'*':'!';let resultType='no-effect',resultLabel='Sem efeito nesta rodada';if(type==='denunciation'&&reports.some(r=>Number(r.source)===Number(a.source)&&Number(r.target)===Number(a.target))){resultType='correct-denunciation';resultLabel='Denúncia correta';}else if(type==='defense'&&roles[Number(a.source)]!=='police')resultLabel='Sem efeito nessa jogada';else if(type==='defense'&&roles[Number(a.target)]==='thief')resultLabel='Sem efeito nessa jogada';else if(type==='denunciation'&&roles[Number(a.source)]!=='victim')resultLabel='Sem efeito nessa jogada';else if(type==='attack'&&roles[Number(a.source)]==='police'){if(caught.some(c=>Number(c.number)===Number(a.target))&&roles[Number(a.target)]==='thief'){resultType='police-capture';resultLabel='Policial capturou o ladrão';}}else if(type==='attack'&&roles[Number(a.source)]==='thief'){if(caught.some(c=>Number(c.number)===Number(a.source))&&roles[Number(a.target)]==='police'){resultType='police-capture';resultLabel='Policial capturou o ladrão';}else if(stolen.some(c=>Number(c.number)===Number(a.target))){resultType='thief-attack-success';resultLabel='Ataque bem-sucedido — carta sequestrada';}else if(defended.has(Number(a.target)))resultLabel='Ataque bloqueado pela defesa';}return{round,participantName:String(s?.ownerName||owner?.name||'Participante'),source:Number(a.source),target:Number(a.target),sourceRole:String(roles[Number(a.source)]||''),actionType:type,symbol,command:Number(a.source)+' > '+Number(a.target)+' '+symbol,resultType,resultLabel};});
 p.history=[...(Array.isArray(p.history)?p.history:[]),...history];p.lastReveals=reveals;p.lastRevealAt=Date.now();p.lastRevealRound=p.round;const remaining=p.cards.filter(c=>c.active).length;if(game.status!=='finished'&&remaining<=4){p.phase='final';p.events.push('Fase final iniciada: restam quatro cartas.');}await saveGame(env,game);await env.DB.prepare('INSERT INTO actions(room_id,actor_uid,round_no,action_json) VALUES(?,?,?,?)').bind(roomId,actorUid||ADMIN_UID,p.round,JSON.stringify(actions)).run();return json({ok:true,round:p.round,phase:p.phase,status:game.status,remainingCards:remaining,public:publicState(game)});
}

async function processRound(game, env, roomId, lines, actorUid) {
  if(game.mode==='multiplayer'||game.private?.useMultiplayerRules===true)return processMultiplayerRound(game,env,roomId,lines,actorUid);
  if (game.status === 'closed') return fail('Esta sala foi encerrada.');
  if (game.status === 'finished') return fail('A partida já terminou.');
  if (game.status === 'paused') return fail('A partida está pausada porque não há participantes elegíveis para realocar os papéis.');
  if (!lines.length) return fail('Cole os comandos da rodada.');
  const p = game.private;
  const wasFinalPhase = p.phase === 'final';
  const actions = lines.map(x => typeof x === 'string' ? parseActionLine(x) : x);
  const bySource = new Map();
  for (const a of actions) {
    const source = p.cards.find(c => c.number === Number(a.source));
    const target = p.cards.find(c => c.number === Number(a.target));
    if (!source || !target || !source.active || !target.active) return fail(`Carta inválida ou fora da partida: ${a.source} > ${a.target}.`);
    if (source.number === target.number && a.type !== 'defense') return fail('Uma carta não pode mirar nela mesma, exceto ao usar defesa (*).');
    if (!['attack', 'defense', 'denunciation'].includes(a.type)) return fail('Tipo de ação inválido.');
    bySource.set(source.number, (bySource.get(source.number) || 0) + 1);
  }
  if (p.phase === 'normal') {
    const expectedOwners = p.participants.filter(x => p.cards.some(c => c.active && c.ownerId === x.id));
    for (const owner of expectedOwners) {
      const ownerCards = p.cards.filter(c => c.active && c.ownerId === owner.id).map(c => c.number);
      const ownerActions = actions.filter(a => ownerCards.includes(Number(a.source)));
      const types = ownerActions.map(a => a.type).sort().join(',');
      if (ownerActions.length !== 3 || types !== 'attack,defense,denunciation') return fail(`${owner.name}: envie exatamente um ataque, uma defesa e uma denúncia.`);
    }
    if (actions.length !== expectedOwners.length * 3) return fail('A rodada contém ações a mais ou a menos.');
  } else {
    const activeOwners = p.participants.filter(owner => p.cards.some(c => c.active && c.ownerId === owner.id));
    const activeCards = p.cards.filter(c => c.active);
    if (actions.length !== activeCards.length) return fail('No mata-mata, cada carta ativa precisa realizar uma ação.');
    for (const card of activeCards) {
      const cardActions = actions.filter(a => Number(a.source) === Number(card.number));
      if (cardActions.length !== 1) return fail(`Carta ${card.number}: envie exatamente uma ação nesta rodada final.`);
    }
  }
  p.round += 1;
  if (game.status === 'waiting') game.status = 'active';
  p.lastActions = actions;
  p.roundResults = [];
  p.lastRoundParticipantIds = [...new Set(actions.map(a => p.cards.find(c => c.number === Number(a.source))?.ownerId).filter(Boolean))];
  p.pendingActions = {};
  const roles = p.roles;
  const thiefCard = p.cards.find(c => c.active && roles[c.number] === 'thief');
  const policeCard = p.cards.find(c => c.active && roles[c.number] === 'police');
  if (!thiefCard || !policeCard) return fail('Papéis secretos inconsistentes; a rodada não foi processada.');
  const reveals=[];
  const correctReports = actions.filter(a => a.type === 'denunciation' && Number(a.target) === thiefCard.number && roles[Number(a.source)] === 'victim');
  if (correctReports.length) {
    const reporter = correctReports[0].source;
    const otherVictims = p.cards.filter(c => c.active && roles[c.number] === 'victim' && c.number !== Number(reporter));
    const markCount = p.cards.filter(c => c.active).length === 4 ? 1 : 2;
    const marked = [thiefCard.number, ...otherVictims.filter(c => c.number !== Number(reporter)).slice().sort(() => Math.random() - .5).slice(0, markCount).map(c => c.number)];
    p.marked = [...new Set([...(p.marked || []), ...marked])];
    p.events.push('Denúncia certa: suspeitos marcados em vermelho.');
    p.lastCorrectReporter = Number(reporter);
    p.lastCorrectReporterOwner = p.cards.find(c => c.number === Number(reporter))?.ownerId || null;
    p.roundResults.push({type:'denunciation-correct',source:Number(reporter),target:Number(thiefCard.number),marked:p.marked.slice()});
    reveals.push({cardNumber:thiefCard.number,resultType:'correctDenunciation',showActor:false,returnFaceDown:true});
  }
  // A defesa representa a ação do policial: protege vítimas, nunca o ladrão.
  const defendedNumbers = new Set(actions.filter(a => a.type === 'defense' && roles[Number(a.target)] !== 'thief').map(a => Number(a.target)));
  const thiefAttack = actions.find(a => a.type === 'attack' && Number(a.source) === thiefCard.number);
  const protectedNo = thiefAttack && defendedNumbers.has(Number(thiefAttack.target)) ? Number(thiefAttack.target) : null;
  if(protectedNo !== null){
    p.events.push('Existe uma carta sob defesa.');
    reveals.push({cardNumber:protectedNo,resultType:'protection',showActor:false,returnFaceDown:true});
    p.roundResults.push({type:'protection',source:null,target:Number(protectedNo)});
  }
  let captured = false, eliminatedVictim = null;
  if (thiefAttack) {
    const target = p.cards.find(c => c.number === Number(thiefAttack.target));
    if (target.number === policeCard.number) {
      eliminate(thiefCard, 'thief'); thiefCard.statusLabel = 'PRESO'; captured = true;
      policeCard.revealed = true; policeCard.statusLabel = 'REALOCADO';
      p.events.push({ type:'police-capture', round:p.round, message:'PRESO', statusLabel:'PRESO' });
      p.events.push({ type:'role-reallocated', round:p.round, message:'REALOCADO', statusLabel:'REALOCADO' });
      p.roundResults.push({type:'police-capture',source:Number(thiefCard.number),target:Number(policeCard.number)});
    } else if (protectedNo === target.number) {
    } else if (roles[target.number] === 'victim') {
      p.stolenCardsByOwner = p.stolenCardsByOwner || {};
      p.stolenCardsByOwner[target.ownerId] = target.number;
      eliminate(target, 'victim'); target.statusLabel = 'SEQUESTRADO'; eliminatedVictim = target.number;
      p.events.push({ type:'thief-attack-success', round:p.round, message:'SEQUESTRADO', statusLabel:'SEQUESTRADO' });
      p.roundResults.push({type:'thief-attack-success',source:Number(thiefCard.number),target:Number(target.number)});
      reveals.push({cardNumber:target.number,resultType:'sequesterSuccess',showActor:true,returnFaceDown:false});
    }
  }
  updateOwners(p);
  if (captured) {
    const reporterOwner = p.lastCorrectReporterOwner;
    const reporterLostNo = reporterOwner ? p.stolenCardsByOwner?.[reporterOwner] : null;
    let recoveredForReporter=false;
    if (reporterLostNo) {
      const recovered = p.cards.find(c => c.number === Number(reporterLostNo));
      if (recovered) { recovered.active = true; recovered.revealed = true; recovered.revealedRole = 'victim'; p.stolenCardsByOwner[reporterOwner] = null; recoveredForReporter=true; reveals.push({cardNumber:recovered.number,resultType:'recovery',showActor:true,returnFaceDown:false});
      p.roundResults.push({type:'denunciation-recovery',source:Number(p.lastCorrectReporter||0),target:Number(recovered.number)}); }
    }
    updateOwners(p);
    if(recoveredForReporter){p.events.push('Denúncia certa, recuperou meu Bias.');p.lastCorrectReporterOwner=null;}
    else{p.events.push('Ataque falhou, Bias recuperado.');}
    reveals.push({cardNumber:thiefCard.number,resultType:'attackFailed',showActor:true,returnFaceDown:false});
    if (p.cards.filter(c => c.active).length > 4) {
      // Antes da fase final, os papéis são realocados entre as cartas sobreviventes.
      if (!reallocate(p)) game.status = 'paused';
      else { p.lastCorrectReporter=null; }
    } else {
      const special = Boolean(p.lastCorrectReporter);
      if (special) makeRanking(p, 'special-denunciation', thiefCard.number, policeCard.number, p.lastCorrectReporter, p.marked.find(n => n !== thiefCard.number && n !== policeCard.number));
      else makeRanking(p, 'police-capture', thiefCard.number, policeCard.number, null, eliminatedVictim);
      setDuoWinner(p, 'police');
      game.status = 'finished'; p.phase = 'finished'; p.events.push('Partida encerrada.');
      for (const c of p.cards) if (!c.revealed) { c.revealed = true; c.revealedRole = roles[c.number]; }
    }
  } else if (eliminatedVictim && wasFinalPhase) {
    // Condição B: na fase final, o ladrão elimina uma vítima sem ser capturado.
    makeRanking(p, 'thief-escape', thiefCard.number, policeCard.number, null, eliminatedVictim);
    setDuoWinner(p, 'thief');
    game.status = 'finished'; p.phase = 'finished';
    p.events.push('O ladrão eliminou uma vítima e escapou. Partida encerrada.');
    for (const c of p.cards) if (!c.revealed) { c.revealed = true; c.revealedRole = roles[c.number]; }
  }
  const historyRound = Number(p.round || 0);
  const roundHistory = actions.map(action => {
    const sourceCard = p.cards.find(card => Number(card.number) === Number(action.source));
    const owner = p.participants.find(person => person.id === sourceCard?.ownerId);
    const type = String(action.type || '');
    const symbol = type === 'attack' ? '#' : type === 'defense' ? '*' : '!';
    let resultType = 'no-effect';
    let resultLabel = 'Sem efeito nesta rodada';
    if (type === 'denunciation' && correctReports.some(report => Number(report.source) === Number(action.source) && Number(report.target) === Number(action.target))) {
      resultType = 'correct-denunciation';
      resultLabel = 'Denúncia correta';
    } else if (type === 'defense' && roles[Number(action.target)] === 'thief') {
      resultLabel = 'Não teve ação nessa jogada';
    } else if (type === 'attack' && Number(action.source) === Number(thiefCard.number)) {
      if (captured && Number(action.target) === Number(policeCard.number)) {
        resultType = 'police-capture';
        resultLabel = 'Policial capturou o ladrão';
      } else if (eliminatedVictim !== null && Number(eliminatedVictim) === Number(action.target)) {
        resultType = 'thief-attack-success';
        resultLabel = 'Ataque bem-sucedido — carta sequestrada';
      } else if (defendedNumbers.has(Number(action.target))) {
        resultLabel = 'Ataque bloqueado pela defesa';
      }
    }
    return {round:historyRound,participantName:String(sourceCard?.ownerName || owner?.name || 'Participante'),source:Number(action.source),target:Number(action.target),actionType:type,symbol,command:Number(action.source)+' > '+Number(action.target)+' '+symbol,resultType,resultLabel};
  });
  p.history = [...(Array.isArray(p.history) ? p.history : []), ...roundHistory];
  p.lastReveals=reveals;p.lastRevealAt=Date.now();p.lastRevealRound=p.round;
  const remaining = p.cards.filter(c => c.active).length;
  if (game.status !== 'finished' && remaining === 4) { p.phase = 'final'; p.events.push('Fase final iniciada: restam quatro cartas.'); }
  await saveGame(env, game);
  await env.DB.prepare('INSERT INTO actions(room_id,actor_uid,round_no,action_json) VALUES(?,?,?,?)')
    .bind(roomId, actorUid || ADMIN_UID, p.round, JSON.stringify(actions)).run();
  return json({ ok: true, round: p.round, phase: p.phase, status: game.status, remainingCards: remaining, public: publicState(game) });
}
export default {
  async scheduled(controller, env, ctx) {
    await ensureRoomPresenceTable(env);
    const cutoff=Date.now()-30*60*1000;
    await env.DB.prepare('UPDATE room_presence SET closed=1 WHERE closed=0 AND last_seen_ms<=?').bind(cutoff).run();
    const stale=await env.DB.prepare("SELECT room_id,status,private_state FROM games WHERE mode='multiplayer' AND status IN ('active','paused') AND updated_at<=datetime('now','-30 minutes')").all();
    for(const row of (stale.results||[])){try{const game={roomId:row.room_id,mode:'multiplayer',status:'closed',private:JSON.parse(row.private_state||'{}')};game.private.phase='closed';game.private.events=(game.private.events||[]).concat('Sala encerrada automaticamente após 30 minutos sem presença.');await saveGame(env,game);}catch(e){}}
  },
  async fetch(request, env) {
    if (request.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const url = new URL(request.url), path = url.pathname;
    try {
      if (path === '/health' && request.method === 'GET') return json({ ok: true, service: 'sherbluss-games', version: '1.0.0' });
      if (path === '/api/sequestro-bias/live/create' && request.method === 'POST') return await createLive(request, env);

      if (path === '/api/game-auth/session' && request.method === 'GET') return await gameAuthSession(request, env);
      if (path === '/api/game-auth/search-handles' && request.method === 'GET') return await gameAuthSearchHandles(request, env);
      if (path === '/api/game-auth/register' && request.method === 'POST') return await gameAuthRegister(request, env);
      if (path === '/api/game-auth/login' && request.method === 'POST') return await gameAuthLogin(request, env);
      if (path === '/api/game-auth/register-handle' && request.method === 'POST') return await gameAuthRegisterHandle(request, env);
      if (path === '/api/game-auth/lookup-handle' && request.method === 'GET') return await gameAuthLookupHandle(request, env);
      if (path === '/api/game-auth/password-reset' && request.method === 'POST') return await gameAuthPasswordReset(request, env);
      const roomPresence = path.match(/^\/api\/sequestro-bias\/rooms\/([^/]+)\/presence$/i);
      if (roomPresence && request.method === 'POST') {
        const user = await authenticate(request), roomId = decodeURIComponent(roomPresence[1]);
        const b = await request.json().catch(()=>({}));
        const token=firestoreToken(request);
        try{await firestoreGet(token,`sequestro_bias_rooms/${encodeURIComponent(roomId)}/players/${encodeURIComponent(user.sub)}`);}catch(e){return fail('Somente participantes desta sala podem atualizar a presença.',403);}
        await ensureRoomPresenceTable(env);
        const prior=await env.DB.prepare('SELECT closed FROM room_presence WHERE room_id=?').bind(roomId).first();
        const game = await loadGame(env,roomId,'multiplayer');
        if(prior?.closed||game?.status==='closed'||game?.status==='finished')return fail('Esta sala já foi encerrada e não pode ser reaberta.',410);
        const now = Date.now();
        await env.DB.prepare('INSERT INTO room_presence(room_id,last_seen_ms,closed) VALUES(?,?,0) ON CONFLICT(room_id) DO UPDATE SET last_seen_ms=excluded.last_seen_ms,closed=0').bind(roomId,now).run();
        if(game){const p=game.private,participant=p.participants.find(x=>x.id===user.sub);if(participant){participant.connected=b.connected===true;participant.lastSeenAt=now;if(b.connected===true)p.lastAllDisconnectedAt=null;else if(!p.participants.some(x=>x.connected===true))p.lastAllDisconnectedAt=now;if(p.hostUid===user.sub&&b.connected!==true){const next=p.participants.find(x=>x.id!==user.sub&&x.connected===true);if(next)p.hostUid=next.id;}await saveGame(env,game);}}
        return json({ok:true,connected:b.connected===true});
      }
      const roomLifecycle = path.match(/^\/api\/sequestro-bias\/rooms\/([^/]+)\/lifecycle$/i);
      if (roomLifecycle && request.method === 'GET') {
        await ensureRoomPresenceTable(env);const roomId=decodeURIComponent(roomLifecycle[1]);
        const row=await env.DB.prepare('SELECT last_seen_ms,closed FROM room_presence WHERE room_id=?').bind(roomId).first();
        const game=await loadGame(env,roomId,'multiplayer');
        return json({ok:true,closed:Boolean(row?.closed)||game?.status==='closed'||game?.status==='finished',lastSeenMs:Number(row?.last_seen_ms||0)});
      }
      const roomForceClose = path.match(/^\/api\/sequestro-bias\/rooms\/([^/]+)\/close$/i);
      if (roomForceClose && request.method === 'POST') {
        const user=await authenticate(request);if(user.sub!==ADMIN_UID)return fail('Somente a administração principal pode fechar salas.',403);
        await ensureRoomPresenceTable(env);const roomId=decodeURIComponent(roomForceClose[1]);
        await env.DB.prepare('INSERT INTO room_presence(room_id,last_seen_ms,closed) VALUES(?,?,1) ON CONFLICT(room_id) DO UPDATE SET last_seen_ms=excluded.last_seen_ms,closed=1').bind(roomId,Date.now()).run();
        const game=await loadGame(env,roomId,'multiplayer');if(game){game.status='closed';game.private.phase='closed';game.private.events.push('Sala encerrada pela administração principal.');await saveGame(env,game);}
        return json({ok:true,closed:true});
      }
      const roomActions = path.match(/^\/api\/sequestro-bias\/rooms\/([^/]+)\/actions$/i);
      if (roomActions && request.method === 'POST') return await submitMultiplayerActions(request, env, decodeURIComponent(roomActions[1]));
      const roomResolve = path.match(/^\/api\/sequestro-bias\/rooms\/([^/]+)\/resolve$/i);
      if (roomResolve && request.method === 'POST') return await resolveMultiplayerRound(request, env, decodeURIComponent(roomResolve[1]));
      const roomStart = path.match(/^\/api\/sequestro-bias\/rooms\/([^/]+)\/start$/i);
      if (roomStart && request.method === 'POST') return await startFirestoreRoom(request, env, decodeURIComponent(roomStart[1]));
      const roomLeave = path.match(/^\/api\/sequestro-bias\/rooms\/([^/]+)\/leave$/i);
      if (roomLeave && request.method === 'POST') {
        const user = await authenticate(request);
        const roomId = decodeURIComponent(roomLeave[1]);
        const game = await loadGame(env, roomId, 'multiplayer');
        if (!game) return fail('Partida multiplayer não encontrada.', 404);
        const p = game.private;
        const participant=p.participants.find(x=>x.id===user.sub);
        if(!participant)return fail('Você não participa desta partida.',403);
        participant.connected=false;participant.lastSeenAt=Date.now();
        if(!p.participants.some(x=>x.connected===true))p.lastAllDisconnectedAt=Date.now();
        if(p.hostUid===user.sub){const next=p.participants.find(x=>x.id!==user.sub&&x.connected===true);if(next)p.hostUid=next.id;}
        p.events.push('Um participante desconectou; a sala mantém o estado para reconexão.');
        await saveGame(env, game);
        return json({ok:true,status:game.status,participantCount:p.participants.length});
      }
      const roomAdmin = path.match(/^\/api\/sequestro-bias\/rooms\/([^/]+)\/admin$/i);
      if (roomAdmin && request.method === 'GET') {
        const user = await authenticate(request);
        if (user.sub !== ADMIN_UID) return fail('Somente a administração principal pode consultar os papéis secretos.', 403);
        const game = await loadGame(env, decodeURIComponent(roomAdmin[1]), 'multiplayer');
        if (!game) return fail('Partida multiplayer não encontrada.', 404);
        return json({ ok:true, round:game.private.round, roles:game.private.roles || {}, cards:game.private.cards.map(card => ({number:Number(card.number),active:Boolean(card.active)})) });
      }
      const roomPublic = path.match(/^\/api\/sequestro-bias\/rooms\/([^/]+)\/public$/i);
      if (roomPublic && request.method === 'GET') {
        const game = await loadGame(env, decodeURIComponent(roomPublic[1]), 'multiplayer');
        if (!game) return fail('Partida multiplayer não encontrada.', 404);
        return json({ ok:true, ...publicState(game) });
      }
      const pub = path.match(/^\/api\/sequestro-bias\/live\/([A-Z0-9]+)\/public$/i);
      if (pub && request.method === 'GET') {
        const game = await loadGame(env, pub[1]);
        if (!game) return fail('Live não encontrada.', 404);
        return json({ ok: true, ...publicState(game) });
      }
      const admin = path.match(/^\/api\/sequestro-bias\/live\/([A-Z0-9]+)\/admin$/i);
      if (admin && (request.method === 'GET' || request.method === 'POST')) {
        const game = await adminGame(request, env, admin[1]);
        if (request.method === 'POST') {
          const body = await request.json().catch(() => ({}));
          if (body.action !== 'reveal-card') return fail('Ação administrativa inválida.');
          const cardNumber = Number(body.cardNumber);
          if (!Number.isInteger(cardNumber)) return fail('Número de carta inválido.');
          if (game.status === 'closed') return fail('Esta Live já foi encerrada.');
          const card = game.private.cards.find(item => Number(item.number) === cardNumber);
          if (!card) return fail('Carta não encontrada.', 404);
          // A revelação altera apenas o estado canônico da face; não cria rótulo nem revela papel secreto.
          if (!card.revealed) {
            card.revealed = true;
            await saveGame(env, game);
          }
          return json({ ok: true, cardNumber, revealed: true, public: publicState(game) });
        }
        return json({ ok: true, ...publicState(game), participants: game.private.participants, roles: game.private.roles, events: game.private.events, lastActions: game.private.lastActions, history: game.private.history || [], adminCards: game.private.cards.slice().sort((a,b)=>Number(a.number)-Number(b.number)).map(c => ({ number: c.number, ownerId: c.ownerId, ownerName: c.ownerName, imageUrl: c.imageUrl, uttImageUrl: c.uttImageUrl || null, uttName: c.uttName || null, isUttCard: c.isUttCard === true, back: c.back, active: c.active, revealed: c.revealed, revealedRole: c.revealedRole, statusLabel: c.statusLabel || null })) });
      }
      const closeLive = path.match(/^\/api\/sequestro-bias\/live\/([A-Z0-9]+)\/close$/i);
      if (closeLive && request.method === 'POST') {
        const game = await adminGame(request, env, closeLive[1]);
        if (game.status !== 'closed') {
          game.status = 'closed';
          game.private.phase = 'closed';
          game.private.events.push('Live encerrada pela administração principal.');
          await saveGame(env, game);
        }
        return json({ ok: true, closed: true });
      }
      const round = path.match(/^\/api\/sequestro-bias\/live\/([A-Z0-9]+)\/round$/i);
      if (round && request.method === 'POST') return await submitRound(request, env, round[1]);
      const reset = path.match(/^\/api\/sequestro-bias\/live\/([A-Z0-9]+)\/reset$/i);
      if (reset && request.method === 'POST') {
        const game = await adminGame(request, env, reset[1]);
        if (game.status === 'closed') return fail('Esta sala foi encerrada e não pode ser reiniciada.');
        const p = game.private;
        p.cards = makeCards(p.participants,p.cardsPerPlayer||5); p.roles = p.useMultiplayerRules===true?assignMultiplayerRoles(p.cards):assignRoles(p.cards); p.round = 0; p.phase = 'normal'; p.marked = []; p.events = ['Partida reiniciada.']; p.ranking = null; p.lastActions = []; p.roundResults=[]; p.history = []; p.pendingActions={};p.performanceStats={};p.lastCorrectReporter = null; p.lastCorrectReporterOwner=null;p.lastCorrectThiefNumber=null;p.lastCorrectReportRound=0;p.lastReveals=[];p.lastRevealAt=0;p.stolenCardsByOwner={};
        game.status = 'waiting'; await saveGame(env, game); return json({ ok: true, message: 'Partida reiniciada.' });
      }
      return fail('Rota não encontrada.', 404);
    } catch (error) {
      return fail(error.message || 'Erro interno no motor do jogo.', error.status || 400);
    }
  }
};
