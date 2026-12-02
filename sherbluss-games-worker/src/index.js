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
function parseParticipants(chatText, count) {
  const lines = String(chatText || '').split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  if (lines.length < count) throw new Error(`Cole os nomes dos ${count} participantes, um por linha.`);
  return lines.slice(0, count).map((line, i) => {
    const [rawName, rawUrls = ''] = line.split('|');
    const urls = rawUrls.split(',').map(x => x.trim()).filter(Boolean).slice(0, 5);
    if (urls.some(u => !/^https:\/\//i.test(u) && !/^\.\.?\//.test(u))) throw new Error(`URL de foto inválida para ${rawName || `participante ${i + 1}`}. Use endereço HTTPS.`);
    return { id: `p${i + 1}`, name: safeName(rawName) || `Participante ${i + 1}`, photoUrls: urls };
  });
}
function makeCards(participants) {
  return participants.flatMap((p, pi) => Array.from({ length: 5 }, (_, ci) => ({
    number: pi * 5 + ci + 1, ownerId: p.id, ownerName: p.name,
    imageUrl: p.photoUrls[ci] || null,
    back: `./jogos/jogo-1/verso${((pi * 5 + ci) % 4) + 1}.png`,
    active: true, revealed: false, revealedRole: null
  })));
}
function assignRoles(cards) {
  const eligible = [...cards];
  const thief = pick(eligible);
  const policeOptions = eligible.filter(c => c.ownerId !== thief.ownerId);
  if (!policeOptions.length) throw new Error('Não foi possível separar ladrão e policial em participantes diferentes.');
  const police = pick(policeOptions);
  const roles = Object.fromEntries(cards.map(c => [c.number, 'victim']));
  roles[thief.number] = 'thief';
  roles[police.number] = 'police';
  return roles;
}
function publicState(game) {
  const p = game.private;
  return {
    roomId: game.roomId, status: game.status, round: p.round, phase: p.phase,
    participantCount: p.participants.length,
    participants: p.participants.map(x => ({ id: x.id, name: x.name, active: x.active })),
    cards: p.cards.map(c => ({ number: c.number, ownerName: c.ownerName, back: c.back,
      imageUrl: c.revealed ? c.imageUrl : null, revealed: c.revealed, revealedRole: c.revealedRole,
      active: c.active, marked: p.marked.includes(c.number) })),
    events: p.events.slice(-8), ranking: p.ranking || null
  };
}
function parseActionLine(line) {
  const m = String(line).trim().match(/^(\d{1,3})\s*(?:>|→|-)\s*(\d{1,3})\s+(ataque|atacar|attack|defesa|defender|defense|den[uú]ncia|denunciar|denunciation)$/i);
  if (!m) throw new Error(`Comando inválido: "${line}". Use: 06 > 18 ataque`);
  const kind = m[3].toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  return { source: Number(m[1]), target: Number(m[2]), type: kind.startsWith('ata') || kind === 'attack' ? 'attack' : kind.startsWith('def') ? 'defense' : 'denunciation' };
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
  const allVictims = p.cards.filter(c => c.number !== thiefNo && c.number !== policeNo);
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
    role: c.number === thiefNo ? 'Ladrão' : c.number === policeNo ? 'Policial' : 'Vítima'
  }));
}
function reallocate(p) {
  const survivors = p.cards.filter(c => c.active);
  const eligible = survivors.filter(c => c.number !== undefined);
  const pairs = [];
  for (const a of eligible) for (const b of eligible) if (a.number !== b.number && a.ownerId !== b.ownerId) pairs.push([a, b]);
  if (!pairs.length) { p.events.push('Não há participantes elegíveis para realocar os papéis. A partida foi pausada.'); return false; }
  p.roles = Object.fromEntries(survivors.map(c => [c.number, 'victim']));
  const [thief, police] = pick(pairs);
  p.roles[thief.number] = 'thief'; p.roles[police.number] = 'police';
  p.marked = [];
  p.events.push('Ladrão e policial realocados.');
  return true;
}
async function loadGame(env, roomId, mode = 'live') {
  const row = await env.DB.prepare('SELECT room_id,status,private_state FROM games WHERE room_id=? AND mode=?').bind(roomId, mode).first();
  if (!row) return null;
  return { roomId: row.room_id, status: row.status, private: JSON.parse(row.private_state || '{}') };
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
  if (!Number.isInteger(count) || count < 4 || count > 20) return fail('Escolha entre 4 e 20 participantes.');
  const participants = parseParticipants(b.chatText, count);
  const cards = makeCards(participants);
  const roles = assignRoles(cards);
  const roomId = id();
  const priv = { participants, cards, roles, round: 0, phase: 'normal', marked: [], events: ['Painel da Live criado.'], ranking: null, lastActions: [] };
  const game = { roomId, status: 'waiting', private: priv };
  const pub = publicState(game);
  await env.DB.prepare(`INSERT INTO games(room_id,mode,status,host_uid,participant_count,chat_text,public_state,private_state)
    VALUES(?,?,?,?,?,?,?,?)`).bind(roomId, 'live', 'waiting', user.sub, count, String(b.chatText || ''), JSON.stringify(pub), JSON.stringify(priv)).run();
  return json({ ok: true, roomId, participantCount: count, cards: cards.length }, 201);
}
const FIRESTORE_ROOT = `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT}/databases/(default)/documents`;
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
  const parts = [`jogos/jogo-1/${category}`];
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
  const requestBody = await request.json().catch(() => ({}));
  const autoAssign = requestBody.autoAssign === true;
  const playerDocs = await firestoreList(token, `sequestro_bias_rooms/${encodeURIComponent(roomId)}/players`);
  const players = playerDocs.map(d => ({ uid: d.name.split('/').pop(), ...firestoreFields(d.fields || {}) }));
  if (players.length < Number(room.minPlayers || 4)) return fail(`São necessários pelo menos ${Number(room.minPlayers || 4)} participantes.`);
  if (players.length > Number(room.maxPlayers || 20)) return fail('A sala ultrapassou o limite de participantes.');

  const maxNumber = Number(room.maxPlayers || 20) * 5;
  const pendingPlayers = players.filter(p => p.ready !== true || !Array.isArray(p.selectedNumbers) || p.selectedNumbers.length !== 5);
  if (pendingPlayers.length && !autoAssign) return fail('Nem todos escolheram seus cinco números. Confirme o sorteio aleatório para continuar.');

  const usedNumbers = new Set();
  for (const player of players.filter(p => !pendingPlayers.includes(p))) {
    const nums = player.selectedNumbers.map(Number);
    if (nums.some(n => !Number.isInteger(n) || n < 1 || n > maxNumber) || new Set(nums).size !== 5 || nums.some(n => usedNumbers.has(n))) {
      return fail('Há números inválidos ou repetidos entre os participantes. Atualize a sala e confirme os números novamente.');
    }
    nums.forEach(n => usedNumbers.add(n));
    player.selectedNumbers = nums;
  }

  if (pendingPlayers.length) {
    const availableNumbers = Array.from({ length: maxNumber }, (_, i) => i + 1).filter(n => !usedNumbers.has(n));
    for (let i = availableNumbers.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [availableNumbers[i], availableNumbers[j]] = [availableNumbers[j], availableNumbers[i]];
    }
    if (availableNumbers.length < pendingPlayers.length * 5) return fail('Não há números livres suficientes para completar o sorteio desta sala.');
    let cursor = 0;
    for (const player of pendingPlayers) {
      player.selectedNumbers = availableNumbers.slice(cursor, cursor + 5);
      player.ready = true;
      cursor += 5;
    }
  }

  const allNumbers = players.flatMap(p => p.selectedNumbers.map(Number));
  if (allNumbers.length !== players.length * 5 || allNumbers.some(n => !Number.isInteger(n) || n < 1 || n > maxNumber) || new Set(allNumbers).size !== allNumbers.length) {
    return fail('Não foi possível validar a distribuição dos números. Atualize a sala e tente novamente.');
  }
  const category = String(room.category || '');
  if (!['atores-asiaticos','atrizes-asiaticas','atores-ocidentais','atrizes-ocidentais'].includes(category)) return fail('Categoria de artistas da sala inválida.');
  const manifestResponse = await fetch(`${SITE_ROOT}/jogos/jogo-1/manifest.json`, { cf: { cacheTtl: 300 } });
  if (!manifestResponse.ok) return fail('Não consegui carregar o manifesto de artistas do SherBluss.');
  const manifest = await manifestResponse.json();
  const includeMini = String(room.gameVersion || '') === '1.0-mini';
  const pool = (manifest.categories?.[category] || []).filter(x => includeMini || !x.miniDrama);
  if (pool.length < allNumbers.length) return fail(`A categoria ${category} tem ${pool.length} artistas disponíveis, mas esta sala precisa de ${allNumbers.length}. Adicione imagens ao manifesto antes de iniciar.`);
  const shuffled = pool.slice().sort(() => Math.random() - 0.5);
  const cards = [];
  let cursor = 0;
  for (const player of players) {
    const nums = player.selectedNumbers.map(Number);
    for (let i = 0; i < nums.length; i++) {
      const artist = shuffled[cursor++];
      cards.push({ number: nums[i], ownerId: player.uid, ownerName: safeName(player.displayName) || 'Participante', imageUrl: assetUrl(category, artist), back: `${SITE_ROOT}/jogos/jogo-1/verso${((nums[i]-1)%4)+1}.png`, active: true, revealed: false, revealedRole: null });
    }
  }
  cards.sort((a,b) => a.number-b.number);
  const roles = assignRoles(cards);
  const priv = { participants: players.map(p => ({ id:p.uid, name:safeName(p.displayName)||'Participante', active:true })), cards, roles, round:0, phase:'normal', marked:[], events:['Partida multiplayer iniciada.'], ranking:null, lastActions:[] };
  const game = { roomId, status:'active', private:priv };
  const pub = publicState(game);
  try {
    await env.DB.prepare(`INSERT INTO games(room_id,mode,status,host_uid,participant_count,chat_text,public_state,private_state) VALUES(?,?,?,?,?,?,?,?)`)
      .bind(roomId,'multiplayer','active',user.sub,players.length,'',JSON.stringify(pub),JSON.stringify(priv)).run();
  } catch (e) {
    if (String(e.message || '').includes('UNIQUE')) return fail('Esta sala já tem uma partida iniciada.');
    throw e;
  }
  return json({ ok:true, roomId, status:'active', message:autoAssign && pendingPlayers.length ? 'Partida iniciada. Os números dos participantes que não escolheram foram sorteados aleatoriamente; as escolhas confirmadas foram mantidas.' : 'Partida iniciada. As cartas permanecem fechadas até serem reveladas.', public:pub }, 201);
}
async function submitRound(request, env, roomId) {
  const game = await adminGame(request, env, roomId);
  if (game.status === 'finished') return fail('A partida já terminou.');
  if (game.status === 'paused') return fail('A partida está pausada porque não há participantes elegíveis para realocar os papéis.');
  const b = await request.json().catch(() => ({}));
  const lines = Array.isArray(b.actions) ? b.actions : String(b.commands || '').split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  if (!lines.length) return fail('Cole os comandos da rodada.');
  const p = game.private;
  const wasFinalPhase = p.phase === 'final';
  const actions = lines.map(x => typeof x === 'string' ? parseActionLine(x) : x);
  const bySource = new Map();
  for (const a of actions) {
    const source = p.cards.find(c => c.number === Number(a.source));
    const target = p.cards.find(c => c.number === Number(a.target));
    if (!source || !target || !source.active || !target.active) return fail(`Carta inválida ou fora da partida: ${a.source} > ${a.target}.`);
    if (source.number === target.number) return fail('Uma carta não pode mirar nela mesma.');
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
    const activeCards = p.cards.filter(c => c.active);
    if (actions.length !== activeCards.length || activeCards.some(c => bySource.get(c.number) !== 1)) return fail('Na fase final, cada carta ativa deve enviar exatamente uma ação.');
  }
  p.round += 1;
  if (game.status === 'waiting') game.status = 'active';
  p.lastActions = actions;
  const roles = p.roles;
  const thiefCard = p.cards.find(c => c.active && roles[c.number] === 'thief');
  const policeCard = p.cards.find(c => c.active && roles[c.number] === 'police');
  if (!thiefCard || !policeCard) return fail('Papéis secretos inconsistentes; a rodada não foi processada.');
  const correctReports = actions.filter(a => a.type === 'denunciation' && Number(a.target) === thiefCard.number && roles[Number(a.source)] === 'victim');
  if (correctReports.length) {
    const reporter = correctReports[0].source;
    const otherVictims = p.cards.filter(c => c.active && roles[c.number] === 'victim' && c.number !== Number(reporter));
    const markCount = p.cards.filter(c => c.active).length === 4 ? 1 : 2;
    const marked = [thiefCard.number, ...otherVictims.slice().sort(() => Math.random() - .5).slice(0, markCount).map(c => c.number)];
    p.marked = [...new Set(marked)];
    p.events.push('Uma denúncia correta revelou suspeitos.');
    p.lastCorrectReporter = Number(reporter);
  }
  const protection = actions.find(a => a.type === 'defense' && Number(a.source) === policeCard.number);
  const protectedNo = protection ? Number(protection.target) : null;
  const thiefAttack = actions.find(a => a.type === 'attack' && Number(a.source) === thiefCard.number);
  let captured = false, eliminatedVictim = null;
  if (thiefAttack) {
    const target = p.cards.find(c => c.number === Number(thiefAttack.target));
    if (target.number === policeCard.number) {
      eliminate(thiefCard, 'thief'); captured = true;
      p.events.push('O ladrão atacou o policial e foi capturado automaticamente.');
    } else if (protectedNo === target.number) {
      p.events.push('Essa carta está sob minha proteção.');
    } else if (roles[target.number] === 'victim') {
      eliminate(target, 'victim'); eliminatedVictim = target.number;
      p.events.push(`A carta ${target.number} foi eliminada.`);
    }
  }
  updateOwners(p);
  if (captured) {
    p.events.push('Ladrão capturado.');
    if (p.cards.filter(c => c.active).length > 4) {
      // Antes da fase final, os papéis são realocados entre as cartas sobreviventes.
      if (!reallocate(p)) game.status = 'paused';
      else { p.lastCorrectReporter = null; }
    } else {
      const special = Boolean(p.lastCorrectReporter && correctReports.length);
      if (special) makeRanking(p, 'special-denunciation', thiefCard.number, policeCard.number, p.lastCorrectReporter, p.marked.find(n => n !== thiefCard.number && n !== policeCard.number));
      else makeRanking(p, 'police-capture', thiefCard.number, policeCard.number, null, eliminatedVictim);
      game.status = 'finished'; p.phase = 'finished'; p.events.push('Partida encerrada.');
      for (const c of p.cards) if (!c.revealed) { c.revealed = true; c.revealedRole = roles[c.number]; }
    }
  } else if (eliminatedVictim && wasFinalPhase) {
    // Condição B: na fase final, o ladrão elimina uma vítima sem ser capturado.
    makeRanking(p, 'thief-escape', thiefCard.number, policeCard.number, null, eliminatedVictim);
    game.status = 'finished'; p.phase = 'finished';
    p.events.push('O ladrão eliminou uma vítima e escapou. Partida encerrada.');
    for (const c of p.cards) if (!c.revealed) { c.revealed = true; c.revealedRole = roles[c.number]; }
  }
  const remaining = p.cards.filter(c => c.active).length;
  if (game.status !== 'finished' && remaining === 4) { p.phase = 'final'; p.events.push('Fase final iniciada: restam quatro cartas.'); }
  await saveGame(env, game);
  await env.DB.prepare('INSERT INTO actions(room_id,actor_uid,round_no,action_json) VALUES(?,?,?,?)')
    .bind(roomId, ADMIN_UID, p.round, JSON.stringify(actions)).run();
  return json({ ok: true, round: p.round, phase: p.phase, status: game.status, remainingCards: remaining, public: publicState(game) });
}
export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const url = new URL(request.url), path = url.pathname;
    try {
      if (path === '/health' && request.method === 'GET') return json({ ok: true, service: 'sherbluss-games', version: '1.0.0' });
      if (path === '/api/sequestro-bias/live/create' && request.method === 'POST') return await createLive(request, env);
      const roomStart = path.match(/^\/api\/sequestro-bias\/rooms\/([^/]+)\/start$/i);
      if (roomStart && request.method === 'POST') return await startFirestoreRoom(request, env, decodeURIComponent(roomStart[1]));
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
        return json({ ok: true, ...publicState(game), participants: game.private.participants, roles: game.private.roles, events: game.private.events, lastActions: game.private.lastActions, adminCards: game.private.cards.map(c => ({ number: c.number, ownerName: c.ownerName, imageUrl: c.imageUrl, back: c.back, active: c.active, revealed: c.revealed, revealedRole: c.revealedRole })) });
      }
      const round = path.match(/^\/api\/sequestro-bias\/live\/([A-Z0-9]+)\/round$/i);
      if (round && request.method === 'POST') return await submitRound(request, env, round[1]);
      const reset = path.match(/^\/api\/sequestro-bias\/live\/([A-Z0-9]+)\/reset$/i);
      if (reset && request.method === 'POST') {
        const game = await adminGame(request, env, reset[1]);
        const p = game.private;
        p.cards = makeCards(p.participants); p.roles = assignRoles(p.cards); p.round = 0; p.phase = 'normal'; p.marked = []; p.events = ['Partida reiniciada.']; p.ranking = null; p.lastActions = []; p.lastCorrectReporter = null;
        game.status = 'waiting'; await saveGame(env, game); return json({ ok: true, message: 'Partida reiniciada.' });
      }
      return fail('Rota não encontrada.', 404);
    } catch (error) {
      return fail(error.message || 'Erro interno no motor do jogo.', error.status || 400);
    }
  }
};
