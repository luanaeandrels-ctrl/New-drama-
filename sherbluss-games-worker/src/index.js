
const ADMIN_UID = 'AwDFf16FsOg7u95ifzz8kvmJQIf2';
const FIREBASE_PROJECT = 'new-drama-e729b';
const CERT_URL = 'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Max-Age': '86400'
};

const enc = new TextEncoder();
let certCache = { expires: 0, value: null };

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: {
    ...CORS,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store, no-cache, must-revalidate'
  }
});

const fail = (message, status = 400) => json({ ok: false, error: message }, status);
const httpError = (message, status) => Object.assign(new Error(message), { status });
const isAdmin = user => user.sub === ADMIN_UID;
const makeId = () => crypto.randomUUID().replace(/-/g, '').slice(0, 10).toUpperCase();
const pick = list => list[Math.floor(Math.random() * list.length)];
const safeName = value => String(value || '').trim().replace(/[<>]/g, '').slice(0, 70);

function decodeB64Url(value) {
  const b64 = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4);
  return Uint8Array.from(atob(b64), char => char.charCodeAt(0));
}

function readDerTlv(bytes, offset) {
  const start = offset;
  const tag = bytes[offset++];
  let length = bytes[offset++];
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4) throw new Error('Certificado Firebase inválido.');
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + bytes[offset++];
  }
  const content = offset;
  const end = content + length;
  if (end > bytes.length) throw new Error('Certificado Firebase inválido.');
  return { tag, start, content, end, length };
}

function certificateSpki(der) {
  const cert = readDerTlv(der, 0);
  const tbs = readDerTlv(der, cert.content);
  let position = tbs.content;
  if (der[position] === 0xa0) position = readDerTlv(der, position).end;
  for (let i = 0; i < 5; i++) position = readDerTlv(der, position).end;
  const spki = readDerTlv(der, position);
  return der.slice(spki.start, spki.end);
}

async function firebaseCerts() {
  if (certCache.value && certCache.expires > Date.now()) return certCache.value;
  const response = await fetch(CERT_URL, { cf: { cacheTtl: 2400, cacheEverything: true } });
  if (!response.ok) throw httpError('Não foi possível validar a sessão Firebase.', 503);
  certCache.value = await response.json();
  certCache.expires = Date.now() + 40 * 60 * 1000;
  return certCache.value;
}

async function authenticate(request) {
  const authorization = request.headers.get('Authorization') || '';
  const token = authorization.replace(/^Bearer\s+/i, '').trim();
  if (!token) throw httpError('Entre na sua conta para continuar.', 401);

  const parts = token.split('.');
  if (parts.length !== 3) throw httpError('Token Firebase inválido.', 401);

  let header;
  let claims;
  try {
    header = JSON.parse(new TextDecoder().decode(decodeB64Url(parts[0])));
    claims = JSON.parse(new TextDecoder().decode(decodeB64Url(parts[1])));
  } catch {
    throw httpError('Token Firebase inválido.', 401);
  }

  const now = Math.floor(Date.now() / 1000);
  if (
    header.alg !== 'RS256' ||
    typeof header.kid !== 'string' ||
    !Number.isFinite(claims.exp) ||
    !Number.isFinite(claims.iat) ||
    !Number.isFinite(claims.auth_time) ||
    typeof claims.sub !== 'string' ||
    claims.sub.length < 1 ||
    claims.sub.length > 128 ||
    claims.aud !== FIREBASE_PROJECT ||
    claims.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT}` ||
    claims.exp <= now ||
    claims.iat > now + 60 ||
    claims.auth_time > now + 60
  ) {
    throw httpError('Sessão Firebase inválida ou expirada.', 401);
  }

  const certs = await firebaseCerts();
  const pem = certs[header.kid];
  if (!pem) {
    certCache.expires = 0;
    throw httpError('Chave de sessão não reconhecida. Entre novamente.', 401);
  }

  try {
    const derBase64 = pem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s/g, '');
    const der = Uint8Array.from(atob(derBase64), char => char.charCodeAt(0));
    const key = await crypto.subtle.importKey(
      'spki',
      certificateSpki(der),
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const valid = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      key,
      decodeB64Url(parts[2]),
      enc.encode(`${parts[0]}.${parts[1]}`)
    );
    if (!valid) throw new Error('invalid signature');
  } catch {
    throw httpError('Assinatura da sessão inválida.', 401);
  }

  return claims;
}

async function requireAdmin(request) {
  const user = await authenticate(request);
  if (!isAdmin(user)) throw httpError('Somente a administração principal pode controlar esta Live.', 403);
  return user;
}

async function readJson(request) {
  const contentLength = Number(request.headers.get('Content-Length') || 0);
  if (contentLength > 150_000) throw httpError('O conteúdo enviado é muito grande.', 413);
  try {
    return await request.json();
  } catch {
    throw httpError('O conteúdo enviado não é um JSON válido.', 400);
  }
}

function parseParticipants(chatText, count) {
  const lines = String(chatText || '').split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  if (lines.length < count) throw new Error(`Cole os nomes dos ${count} participantes, um por linha.`);

  return lines.slice(0, count).map((line, index) => {
    const separator = line.indexOf('|');
    const rawName = separator >= 0 ? line.slice(0, separator) : line;
    const rawUrls = separator >= 0 ? line.slice(separator + 1) : '';
    const photoUrls = rawUrls.split(',').map(url => url.trim()).filter(Boolean).slice(0, 5);

    if (photoUrls.some(url => !/^https:\/\//i.test(url))) {
      throw new Error(`As fotos de ${rawName || `participante ${index + 1}`} precisam usar endereços HTTPS completos.`);
    }

    return {
      id: `p${index + 1}`,
      name: safeName(rawName) || `Participante ${index + 1}`,
      photoUrls,
      active: true
    };
  });
}

function makeCards(participants) {
  return participants.flatMap((participant, participantIndex) =>
    Array.from({ length: 5 }, (_, cardIndex) => ({
      number: participantIndex * 5 + cardIndex + 1,
      ownerId: participant.id,
      ownerName: participant.name,
      imageUrl: participant.photoUrls[cardIndex] || null,
      back: `./jogos/jogo-1/verso${((participantIndex * 5 + cardIndex) % 4) + 1}.png`,
      active: true,
      revealed: false,
      revealedRole: null
    }))
  );
}

function assignRoles(cards) {
  if (cards.length < 2) throw new Error('São necessárias pelo menos duas cartas para distribuir os papéis.');
  const thief = pick(cards);
  const policeOptions = cards.filter(card => card.ownerId !== thief.ownerId);
  if (!policeOptions.length) throw new Error('Ladrão e policial precisam pertencer a participantes diferentes.');
  const police = pick(policeOptions);
  const roles = Object.fromEntries(cards.map(card => [card.number, 'victim']));
  roles[thief.number] = 'thief';
  roles[police.number] = 'police';
  return roles;
}

function publicState(game) {
  const state = game.private;
  return {
    roomId: game.roomId,
    status: game.status,
    round: state.round,
    phase: state.phase,
    participantCount: state.participants.length,
    participants: state.participants.map(participant => ({
      id: participant.id,
      name: participant.name,
      active: participant.active !== false
    })),
    cards: state.cards.map(card => ({
      number: card.number,
      ownerName: card.ownerName,
      back: card.back,
      imageUrl: card.revealed ? card.imageUrl : null,
      revealed: card.revealed,
      revealedRole: card.revealed ? card.revealedRole : null,
      active: card.active,
      marked: state.marked.includes(card.number)
    })),
    events: state.events.slice(-8),
    ranking: state.ranking || null
  };
}

function parseActionLine(line) {
  const match = String(line).trim().match(/^(\d{1,3})\s*(?:>|→|-)\s*(\d{1,3})\s+(ataque|atacar|attack|defesa|defender|defense|den[uú]ncia|denunciar|denunciation)$/i);
  if (!match) throw new Error(`Comando inválido: "${line}". Use: 06 > 18 ataque`);
  const kind = match[3].toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  return {
    source: Number(match[1]),
    target: Number(match[2]),
    type: kind.startsWith('ata') || kind === 'attack'
      ? 'attack'
      : kind.startsWith('def')
        ? 'defense'
        : 'denunciation'
  };
}

function normalizeActions(input) {
  if (!Array.isArray(input)) throw new Error('A lista de ações é inválida.');
  return input.map(item => {
    if (typeof item === 'string') return parseActionLine(item);
    if (!item || typeof item !== 'object') throw new Error('Existe uma ação em formato inválido.');
    const source = Number(item.source);
    const target = Number(item.target);
    const type = String(item.type || '').toLowerCase();
    if (!Number.isInteger(source) || !Number.isInteger(target) || !['attack', 'defense', 'denunciation'].includes(type)) {
      throw new Error('Existe uma ação com carta ou tipo inválido.');
    }
    return { source, target, type };
  });
}

function eliminate(card, role) {
  card.active = false;
  card.revealed = true;
  card.revealedRole = role;
}

function updateOwners(state) {
  for (const participant of state.participants) {
    participant.active = state.cards.some(card => card.active && card.ownerId === participant.id);
  }
}

function makeRanking(state, kind, thiefNumber, policeNumber, reporterNumber, victimNumber) {
  const thief = state.cards.find(card => card.number === thiefNumber);
  const police = state.cards.find(card => card.number === policeNumber);
  const victims = state.cards.filter(card => card.number !== thiefNumber && card.number !== policeNumber);
  let ordered = [];

  if (kind === 'special-denunciation') {
    const reporter = state.cards.find(card => card.number === reporterNumber);
    const otherVictim = victims.find(card => card.number !== reporterNumber);
    ordered = [reporter, police, otherVictim, thief];
  } else if (kind === 'thief-escape') {
    const eliminatedVictim = state.cards.find(card => card.number === victimNumber);
    const survivor = victims.find(card => card.number !== victimNumber && card.active);
    ordered = [thief, survivor || victims.find(card => card.number !== victimNumber), police, eliminatedVictim];
  } else {
    const attackedVictim = state.cards.find(card => card.number === victimNumber && card.number !== thiefNumber && card.number !== policeNumber);
    const lastVictimAction = [...(state.lastActions || [])].reverse().find(action =>
      state.roles[Number(action.source)] === 'victim' &&
      Number(action.source) !== reporterNumber &&
      Number(action.source) !== thiefNumber &&
      Number(action.source) !== policeNumber
    );
    const contributor = lastVictimAction && state.cards.find(card => card.number === Number(lastVictimAction.source));
    const second = attackedVictim || contributor || victims.find(card => card.active);
    const third = victims.find(card => card.number !== (second || {}).number);
    ordered = [police, second, third, thief];
  }

  const seen = new Set();
  state.ranking = ordered
    .filter(card => card && !seen.has(card.number) && seen.add(card.number))
    .map((card, index) => ({
      place: index + 1,
      card: card.number,
      participant: card.ownerName,
      role: card.number === thiefNumber ? 'Ladrão' : card.number === policeNumber ? 'Policial' : 'Vítima'
    }));
}

function reallocate(state) {
  const survivors = state.cards.filter(card => card.active);
  const pairs = [];
  for (const thiefCandidate of survivors) {
    for (const policeCandidate of survivors) {
      if (thiefCandidate.number !== policeCandidate.number && thiefCandidate.ownerId !== policeCandidate.ownerId) {
        pairs.push([thiefCandidate, policeCandidate]);
      }
    }
  }
  if (!pairs.length) {
    state.events.push('Não há participantes elegíveis para realocar os papéis. A partida foi pausada.');
    return false;
  }
  state.roles = Object.fromEntries(survivors.map(card => [card.number, 'victim']));
  const [thief, police] = pick(pairs);
  state.roles[thief.number] = 'thief';
  state.roles[police.number] = 'police';
  state.marked = [];
  state.lastCorrectReporter = null;
  state.events.push('Ladrão e policial realocados.');
  return true;
}

async function loadGame(env, roomId) {
  const row = await env.DB.prepare(
    'SELECT room_id, status, private_state FROM games WHERE room_id = ? AND mode = ?'
  ).bind(roomId, 'live').first();
  if (!row) return null;
  let privateState;
  try {
    privateState = JSON.parse(row.private_state || '{}');
  } catch {
    throw httpError('Os dados privados desta partida estão corrompidos.', 500);
  }
  return { roomId: row.room_id, status: row.status, private: privateState };
}

async function saveGame(env, game) {
  const publicSnapshot = publicState(game);
  const result = await env.DB.prepare(
    'UPDATE games SET status = ?, public_state = ?, private_state = ?, updated_at = CURRENT_TIMESTAMP WHERE room_id = ?'
  ).bind(game.status, JSON.stringify(publicSnapshot), JSON.stringify(game.private), game.roomId).run();
  if (!result.success) throw httpError('Não foi possível salvar o estado da partida.', 500);
}

async function adminGame(request, env, roomId) {
  await requireAdmin(request);
  const game = await loadGame(env, roomId);
  if (!game) throw httpError('Live não encontrada.', 404);
  return game;
}

async function createLive(request, env) {
  const user = await requireAdmin(request);
  const body = await readJson(request);
  const count = Number(body.participantCount);
  if (!Number.isInteger(count) || count < 4 || count > 20) return fail('Escolha entre 4 e 20 participantes.');

  const participants = parseParticipants(body.chatText, count);
  const cards = makeCards(participants);
  const roles = assignRoles(cards);
  const roomId = makeId();
  const privateState = {
    participants,
    cards,
    roles,
    round: 0,
    phase: 'normal',
    marked: [],
    events: ['Painel da Live criado.'],
    ranking: null,
    lastActions: [],
    lastCorrectReporter: null
  };
  const game = { roomId, status: 'waiting', private: privateState };
  const publicSnapshot = publicState(game);

  await env.DB.prepare(
    `INSERT INTO games (room_id, mode, status, host_uid, participant_count, chat_text, public_state, private_state)
     VALUES (?, 'live', 'waiting', ?, ?, ?, ?, ?)`
  ).bind(
    roomId,
    user.sub,
    count,
    String(body.chatText || '').slice(0, 100000),
    JSON.stringify(publicSnapshot),
    JSON.stringify(privateState)
  ).run();

  return json({ ok: true, roomId, participantCount: count, cards: cards.length }, 201);
}

async function submitRound(request, env, roomId) {
  const game = await adminGame(request, env, roomId);
  if (game.status === 'finished') return fail('A partida já terminou.');
  if (game.status === 'paused') return fail('A partida está pausada porque não há participantes elegíveis para realocar os papéis.');

  const body = await readJson(request);
  const rawActions = Array.isArray(body.actions)
    ? body.actions
    : String(body.commands || '').split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  if (!rawActions.length) return fail('Cole os comandos da rodada.');

  const state = game.private;
  const wasFinalPhase = state.phase === 'final';
  const actions = normalizeActions(rawActions);
  const actionsBySource = new Map();

  for (const action of actions) {
    const source = state.cards.find(card => card.number === action.source);
    const target = state.cards.find(card => card.number === action.target);
    if (!source || !target || !source.active || !target.active) {
      return fail(`Carta inválida ou fora da partida: ${action.source} > ${action.target}.`);
    }
    if (source.number === target.number) return fail('Uma carta não pode mirar nela mesma.');
    actionsBySource.set(source.number, (actionsBySource.get(source.number) || 0) + 1);
  }

  if (state.phase === 'normal') {
    const activeParticipants = state.participants.filter(participant =>
      state.cards.some(card => card.active && card.ownerId === participant.id)
    );
    for (const participant of activeParticipants) {
      const ownedActiveCards = state.cards
        .filter(card => card.active && card.ownerId === participant.id)
        .map(card => card.number);
      const participantActions = actions.filter(action => ownedActiveCards.includes(action.source));
      const types = participantActions.map(action => action.type).sort().join(',');
      if (participantActions.length !== 3 || types !== 'attack,defense,denunciation') {
        return fail(`${participant.name}: envie exatamente um ataque, uma defesa e uma denúncia.`);
      }
    }
    if (actions.length !== activeParticipants.length * 3) return fail('A rodada contém ações a mais ou a menos.');
  } else if (state.phase === 'final') {
    const activeCards = state.cards.filter(card => card.active);
    if (actions.length !== activeCards.length || activeCards.some(card => actionsBySource.get(card.number) !== 1)) {
      return fail('Na fase final, cada carta ativa deve enviar exatamente uma ação.');
    }
  } else {
    return fail('A fase atual da partida é inválida.', 409);
  }

  const thiefCard = state.cards.find(card => card.active && state.roles[card.number] === 'thief');
  const policeCard = state.cards.find(card => card.active && state.roles[card.number] === 'police');
  if (!thiefCard || !policeCard) return fail('Papéis secretos inconsistentes; a rodada não foi processada.', 409);

  state.round += 1;
  if (game.status === 'waiting') game.status = 'active';
  state.lastActions = actions;

  const correctReports = actions.filter(action =>
    action.type === 'denunciation' &&
    action.target === thiefCard.number &&
    state.roles[action.source] === 'victim'
  );
  if (correctReports.length) {
    const reporter = correctReports[0].source;
    const otherVictims = state.cards.filter(card =>
      card.active && state.roles[card.number] === 'victim' && card.number !== reporter
    );
    const markCount = state.cards.filter(card => card.active).length === 4 ? 1 : 2;
    const shuffledVictims = [...otherVictims].sort(() => Math.random() - 0.5);
    state.marked = [...new Set([thiefCard.number, ...shuffledVictims.slice(0, markCount).map(card => card.number)])];
    state.lastCorrectReporter = reporter;
    state.events.push('Uma denúncia correta revelou suspeitos.');
  }

  const policeDefense = actions.find(action => action.type === 'defense' && action.source === policeCard.number);
  const protectedCardNumber = policeDefense ? policeDefense.target : null;
  const thiefAttack = actions.find(action => action.type === 'attack' && action.source === thiefCard.number);
  let captured = false;
  let eliminatedVictim = null;

  if (thiefAttack) {
    const target = state.cards.find(card => card.number === thiefAttack.target);
    if (target.number === policeCard.number) {
      eliminate(thiefCard, 'thief');
      captured = true;
      state.events.push('O ladrão atacou o policial e foi capturado automaticamente.');
    } else if (protectedCardNumber === target.number) {
      state.events.push('Essa carta está sob minha proteção.');
    } else if (state.roles[target.number] === 'victim') {
      eliminate(target, 'victim');
      eliminatedVictim = target.number;
      state.events.push(`A carta ${target.number} foi eliminada.`);
    }
  }

  updateOwners(state);

  if (captured) {
    state.events.push('Ladrão capturado.');
    const remainingAfterCapture = state.cards.filter(card => card.active).length;
    if (remainingAfterCapture > 4) {
      if (!reallocate(state)) game.status = 'paused';
    } else {
      const decisiveReport = Number.isInteger(state.lastCorrectReporter) ? state.lastCorrectReporter : null;
      if (decisiveReport !== null) {
        makeRanking(state, 'special-denunciation', thiefCard.number, policeCard.number, decisiveReport, null);
      } else {
        makeRanking(state, 'police-capture', thiefCard.number, policeCard.number, null, eliminatedVictim);
      }
      game.status = 'finished';
      state.phase = 'finished';
      state.events.push('Partida encerrada.');
      for (const card of state.cards) {
        if (!card.revealed) {
          card.revealed = true;
          card.revealedRole = state.roles[card.number];
        }
      }
    }
  } else if (eliminatedVictim && wasFinalPhase) {
    makeRanking(state, 'thief-escape', thiefCard.number, policeCard.number, null, eliminatedVictim);
    game.status = 'finished';
    state.phase = 'finished';
    state.events.push('O ladrão eliminou uma vítima e escapou. Partida encerrada.');
    for (const card of state.cards) {
      if (!card.revealed) {
        card.revealed = true;
        card.revealedRole = state.roles[card.number];
      }
    }
  }

  const remaining = state.cards.filter(card => card.active).length;
  if (game.status !== 'finished' && game.status !== 'paused' && remaining === 4) {
    state.phase = 'final';
    state.events.push('Fase final iniciada: restam quatro cartas.');
  }

  const publicSnapshot = publicState(game);
  await env.DB.batch([
    env.DB.prepare(
      'UPDATE games SET status = ?, public_state = ?, private_state = ?, updated_at = CURRENT_TIMESTAMP WHERE room_id = ?'
    ).bind(game.status, JSON.stringify(publicSnapshot), JSON.stringify(state), roomId),
    env.DB.prepare(
      'INSERT INTO actions (room_id, actor_uid, round_no, action_json) VALUES (?, ?, ?, ?)'
    ).bind(roomId, ADMIN_UID, state.round, JSON.stringify(actions))
  ]);

  return json({
    ok: true,
    round: state.round,
    phase: state.phase,
    status: game.status,
    remainingCards: remaining,
    public: publicSnapshot
  });
}

async function getPublicLive(env, roomId) {
  const game = await loadGame(env, roomId);
  if (!game) return fail('Live não encontrada.', 404);
  return json({ ok: true, ...publicState(game) });
}

async function getAdminLive(request, env, roomId) {
  const game = await adminGame(request, env, roomId);
  return json({
    ok: true,
    ...publicState(game),
    privateParticipants: game.private.participants,
    privateRoles: game.private.roles,
    privateEvents: game.private.events,
    lastActions: game.private.lastActions
  });
}

async function resetLive(request, env, roomId) {
  const game = await adminGame(request, env, roomId);
  const state = game.private;
  state.cards = makeCards(state.participants);
  state.roles = assignRoles(state.cards);
  state.participants = state.participants.map(participant => ({ ...participant, active: true }));
  state.round = 0;
  state.phase = 'normal';
  state.marked = [];
  state.events = ['Partida reiniciada.'];
  state.ranking = null;
  state.lastActions = [];
  state.lastCorrectReporter = null;
  game.status = 'waiting';
  await saveGame(env, game);
  return json({ ok: true, message: 'Partida reiniciada.', public: publicState(game) });
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    try {
      if (path === '/health' && request.method === 'GET') {
        return json({ ok: true, service: 'sherbluss-games', version: '1.0.1' });
      }

      if (path === '/api/sequestro-bias/live/create' && request.method === 'POST') {
        return await createLive(request, env);
      }

      const publicMatch = path.match(/^\/api\/sequestro-bias\/live\/([A-Z0-9]+)\/public$/i);
      if (publicMatch && request.method === 'GET') {
        return await getPublicLive(env, publicMatch[1].toUpperCase());
      }

      const adminMatch = path.match(/^\/api\/sequestro-bias\/live\/([A-Z0-9]+)\/admin$/i);
      if (adminMatch && request.method === 'GET') {
        return await getAdminLive(request, env, adminMatch[1].toUpperCase());
      }

      const roundMatch = path.match(/^\/api\/sequestro-bias\/live\/([A-Z0-9]+)\/round$/i);
      if (roundMatch && request.method === 'POST') {
        return await submitRound(request, env, roundMatch[1].toUpperCase());
      }

      const resetMatch = path.match(/^\/api\/sequestro-bias\/live\/([A-Z0-9]+)\/reset$/i);
      if (resetMatch && request.method === 'POST') {
        return await resetLive(request, env, resetMatch[1].toUpperCase());
      }

      return fail('Rota não encontrada.', 404);
    } catch (error) {
      const status = Number.isInteger(error.status) ? error.status : 500;
      if (status >= 500) return fail('O motor do jogo encontrou um erro interno. Tente novamente.', status);
      return fail(error.message || 'Não foi possível concluir a operação.', status);
    }
  }
};
