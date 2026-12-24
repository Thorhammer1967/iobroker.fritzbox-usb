/**
 * ioBroker.fritzbox-usb — FRITZ!Box USB-Fernanschluss (AURA) als lokaler TCP-Port.
 * Basierend auf novag/ha-fritzbox-usb-bridge (MIT License, Copyright 2026 Hendrik (novag)).
 */
'use strict';

const utils = require('@iobroker/adapter-core');
const net = require('node:net');
const crypto = require('node:crypto');
const http = require('node:http');
const AURA_PORT = 2066;
const T_HELLO = 0x0300, T_CONTROL = 0x0401, T_BULK_OUT = 0x0402, T_BULK_IN = 0x0403;
const T_EP_RESET = 0x0406, T_SET_CONFIG = 0x0305;
const REPLY = 0x8000, NO_TAG = 0xFFFF;
const ST_OK = 0, ST_MORE = 1;
const MAX_BULK_IN = 4096;
const TAG_SETUP = 0xF000, TAG_HEALTH = 0xE000, TAG_CTRL = 0xD000;
const TAG_IN_BASE = 0x4000, TAG_IN_SPAN = 0x4000, TAG_OUT_SPAN = 0x3FFF;

// ---- FRITZ!Box Web-Login (login_sid.lua v2, PBKDF2) + generic/aura API ----
// wird fuer Auto-Recovery genutzt: USB-Fernanschluss kurz aus/an schalten,
// damit ein haengendes Geraet von der Box freigegeben wird (novag fritz_web.py).
function httpReq(opts, body) {
    return new Promise((resolve, reject) => {
        const req = http.request(opts, res => {
            let data = '';
            res.on('data', c => data += c);
            res.on('end', () => resolve({ status: res.statusCode, body: data }));
        });
        req.on('error', reject);
        req.setTimeout(15000, () => req.destroy(new Error('HTTP timeout')));
        req.end(body);
    });
}
class FritzWeb {
    constructor(box, user, password) {
        this.base = `http://${box}`;
        this.user = user; this.password = password; this.sid = null;
    }
    async login() {
        const r1 = await httpReq({ host: this.base.split('//')[1], path: '/login_sid.lua?version=2', method: 'GET' });
        const m = /<Challenge>([^<]+)<\/Challenge>/.exec(r1.body);
        if (!m || !m[1].startsWith('2$')) throw new Error('Box does not offer PBKDF2 login (version 2)');
        const [, iter1, salt1, iter2, salt2] = m[1].split('$');
        const h1 = crypto.pbkdf2Sync(this.password, Buffer.from(salt1, 'hex'), parseInt(iter1, 10), 32, 'sha256');
        const h2 = crypto.pbkdf2Sync(h1, Buffer.from(salt2, 'hex'), parseInt(iter2, 10), 32, 'sha256');
        const body = `username=${encodeURIComponent(this.user)}&response=${encodeURIComponent(salt2 + '$' + h2.toString('hex'))}`;
        const r2 = await httpReq({ host: this.base.split('//')[1], path: '/login_sid.lua?version=2', method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }, body);
        const sid = /<SID>([0-9a-f]+)<\/SID>/.exec(r2.body);
        if (!sid || /^0+$/.test(sid[1])) {
            const bt = /<BlockTime>(\d+)<\/BlockTime>/.exec(r2.body);
            throw new Error(`Web login failed: user=${JSON.stringify(this.user)} pwlen=${this.password ? this.password.length : 0} BlockTime=${bt ? bt[1] : '?'}`);
        }
        this.sid = sid[1];
    }
    async api(method, resource, payload) {
        if (!this.sid) await this.login();
        const host = this.base.split('//')[1];
        const r = await httpReq({
            host, path: `/api/v0/${resource}`, method,
            headers: { 'AUTHORIZATION': `AVM-SID ${this.sid}`, 'Content-Type': 'application/json' }
        }, payload ? JSON.stringify(payload) : undefined);
        if (r.status >= 400) throw new Error(`api ${method} ${resource}: HTTP ${r.status} ${r.body.slice(0, 120)}`);
        return r.body ? JSON.parse(r.body) : {};
    }
    async getAura() { return this.api('GET', 'generic/aura'); }
    async setAura(fields) { return this.api('PUT', 'generic/aura', fields); }
    async logout() {
        if (!this.sid) return;
        try { await httpReq({ host: this.base.split('//')[1], path: `/login_sid.lua?version=2&logout=1&sid=${this.sid}`, method: 'GET' }); } catch (e) {}
        this.sid = null;
    }
}

function msg(mtype, tag = NO_TAG, status = 0, body = Buffer.alloc(0)) {
    const hdr = Buffer.alloc(8);
    hdr.writeUInt16LE(8 + body.length, 0);
    hdr.writeUInt16LE(mtype, 2);
    hdr.writeUInt16LE(tag, 4);
    hdr.writeUInt16LE(status, 6);
    return Buffer.concat([hdr, body]);
}
function hello() { const b = Buffer.alloc(2); b.writeUInt16LE(0x0101, 0); return msg(T_HELLO, NO_TAG, 0, b); }
function control(tag, bm, breq, wvalue, windex, wlength, out = Buffer.alloc(0)) {
    // novag: wLength = len(out_data) wenn OUT-Daten, sonst gewuenschte IN-Laenge
    const len = out.length ? out.length : wlength;
    const body = Buffer.alloc(1 + 8 + out.length);
    body[0] = 0; // pipe
    body[1] = bm; body[2] = breq;
    body.writeUInt16LE(wvalue, 3); body.writeUInt16LE(windex, 5); body.writeUInt16LE(len, 7);
    if (out.length) out.copy(body, 9);
    return msg(T_CONTROL, tag, 0, body);
}
function bulkOut(tag, pipeByte, data) {
    return msg(T_BULK_OUT, tag, 0, Buffer.concat([Buffer.from([pipeByte]), data]));
}
function bulkIn(tag, pipeByte, length = MAX_BULK_IN) {
    const b = Buffer.alloc(5);
    b[0] = pipeByte; b.writeUInt32LE(length, 1);
    return msg(T_BULK_IN, tag, 0, b);
}
function epReset(tag, pipeByte) { return msg(T_EP_RESET, tag, 0, Buffer.from([pipeByte])); }
function setConfig(tag, value) { return msg(T_SET_CONFIG, tag, 0, Buffer.from([value])); }

// ---- HTTP Digest Auth (FRITZ!Box AURA SOAP on :49000) ----
function md5(s) { return crypto.createHash('md5').update(s).digest('hex'); }
function soapCall(box, user, pass, action, args, nonceState, dbg) {
    return new Promise((resolve, reject) => {
        const service = 'urn:schemas-any-com:service:aura:1';
        const body = Object.entries(args).map(([k, v]) => `<${k}>${String(v).replace(/&/g,'&amp;').replace(/</g,'&lt;')}</${k}>`).join('');
        const env = `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:${action} xmlns:u="${service}">${body}</u:${action}></s:Body></s:Envelope>`;
        const doReq = (authHeader) => {
            if (dbg) dbg(`doReq action=${action} authHeader=${authHeader ? authHeader.slice(0, 60) + '…' : 'null'}`);
            const req = http.request({
                host: box, port: 49000, path: '/upnp/control/aura', method: 'POST',
                headers: {
                    'Content-Type': 'text/xml; charset="utf-8"',
                    'SOAPAction': `"${service}#${action}"`,
                    ...(authHeader ? { 'Authorization': authHeader } : {})
                }
            }, res => {
                let data = '';
                res.on('data', c => data += c);
                res.on('end', () => {
                    if (res.statusCode === 401 && user && user.length > 0) {
                        const wa = res.headers['www-authenticate'] || '';
                        if (dbg) dbg(`401 action=${action} wa=${wa}`);
                        const m = /Digest\s+realm="([^"]*)"\s*,\s*nonce="([^"]*)"/i.exec(wa);
                        if (m) {
                            if (!nonceState.realm || nonceState.realm !== m[1] || nonceState.nonce !== m[2]) { nonceState.realm = m[1]; nonceState.nonce = m[2]; nonceState.nc = 0; }
                            const esc = s => s.replace(/[\\"]/g, '\\$&');
                            const ha1 = md5(`${user}:${m[1]}:${pass}`);
                            const ha2 = md5(`POST:/upnp/control/aura`);
                            const cnonce = crypto.randomBytes(8).toString('hex');
                            nonceState.nc++;
                            const nc = nonceState.nc.toString(16).padStart(8, '0');
                            const resp = md5(`${ha1}:${m[2]}:${nc}:${cnonce}:auth:${ha2}`);
                            // WICHTIG (novag PROTOCOL.md): uri OHNE fuehrenden Query — exakt der Pfad,
                            // und der Box ist es egal, ob MIT oder OHNE fuehrendem Slash gerechnet wird,
                            // solange HA2 und uri zusammenpassen. Wir nehmen konsistent "/upnp/control/aura".
                            const auth = `Digest username="${esc(user)}", realm="${esc(m[1])}", nonce="${esc(m[2])}", uri="/upnp/control/aura", response="${resp}", algorithm=MD5, qop=auth, nc=${nc}, cnonce="${cnonce}"`;
                            if (dbg) dbg(`digest action=${action} user=${user} pwlen=${pass ? pass.length : 0} pwIsEnc=${String(pass).startsWith('$/')} nc=${nc} ha1=${ha1} nonce=${m[2]} resp=${resp}`);
                            doReq(auth);
                            return;
                        }
                        // 401 OHNE Digest-Challenge (wie bei ConnectDevice mit eingeschraenktem User):
                        // nicht endlos retryen — klarer Fehler.
                        return reject(new Error(`${action}: HTTP 401 (no digest challenge - user lacks permission "FRITZ!Box settings"/USB remote port)`));
                    }
                    if (res.statusCode >= 400 && authHeader && dbg) dbg(`reply_with_auth action=${action} HTTP ${res.statusCode} data=${data.slice(0, 100)}`);
                    if (res.statusCode === 401 && authHeader) {
                        // Nonce abgelaufen/ungueltig (stale=true) -> einmal frischen Nonce holen und wiederholen
                        const wa = res.headers['www-authenticate'] || '';
                        const m = /Digest\s+realm="([^"]*)"\s*,\s*nonce="([^"]*)"(?:\s*,\s*stale=(\w+))?/i.exec(wa);
                        if (m && /stale=true/i.test(wa)) {
                            nonceState.realm = m[1]; nonceState.nonce = m[2]; nonceState.nc = 0;
                            const esc = s => s.replace(/[\\"]/g, '\\$&');
                            const ha1 = md5(`${user}:${m[1]}:${pass}`);
                            const ha2 = md5(`POST:/upnp/control/aura`);
                            const cnonce = crypto.randomBytes(8).toString('hex');
                            nonceState.nc++;
                            const nc = nonceState.nc.toString(16).padStart(8, '0');
                            const resp = md5(`${ha1}:${m[2]}:${nc}:${cnonce}:auth:${ha2}`);
                            const auth2 = `Digest username="${esc(user)}", realm="${esc(m[1])}", nonce="${esc(m[2])}", uri="/upnp/control/aura", response="${resp}", algorithm=MD5, qop=auth, nc=${nc}, cnonce="${cnonce}"`;
                            doReq(auth2);
                            return;
                        }
                        return reject(new Error(`${action}: HTTP 401 (Digest abgelehnt): ${wa.slice(0, 120)}`));
                    }
                    if (res.statusCode === 401 && !user) return reject(new Error(`${action}: HTTP 401 (anonymous not allowed)`));
                    if (res.statusCode >= 400) {
                        // SOAP-Fault (HTTP 500) ist eine normale fachliche Antwort der Box —
                        // z.B. wenn aurad kurz nach dem AURA-Restart noch nicht bereit ist.
                        if (data.includes('<s:Fault>') || data.includes('Fault')) return resolve({ _fault: action });
                        return reject(new Error(`${action}: HTTP ${res.statusCode} ${data.slice(0, 200)}`));
                    }
                    const out = {};
                    const re = /<(New[A-Za-z]+)>([^<]*)</g; let m;
                    while ((m = re.exec(data))) out[m[1]] = m[2];
                    resolve(out);
                });
            });
            req.on('error', reject);
            req.setTimeout(10000, () => req.destroy(new Error('SOAP timeout')));
            req.end(env);
        };
        doReq(null);
    });
}

// ---- AURA data-link reader ----
class LinkReader {
    constructor() { this.buf = Buffer.alloc(0); this.waiters = []; }
    feed(chunk) {
        this.buf = Buffer.concat([this.buf, chunk]);
        while (this.buf.length >= 8) {
            const len = this.buf.readUInt16LE(0);
            if (len < 8 || this.buf.length < len) break;
            const raw = this.buf.slice(0, len);
            this.buf = this.buf.slice(len);
            const m = {
                type: raw.readUInt16LE(2), tag: raw.readUInt16LE(4),
                status: raw.readUInt16LE(6), body: raw.slice(8), raw,
                get data() { return this.body.slice(1); }
            };
            const w = this.waiters.findIndex(x => x.type === (m.type) && (x.tag === NO_TAG || x.tag === m.tag));
            if (w >= 0) { const [item] = this.waiters.splice(w, 1); item.resolve(m); }
            else if (this.onMsg) this.onMsg(m);
        }
    }
    request(type, tag, timeoutMs = 10000) {
        return new Promise((resolve, reject) => {
            const w = { type, tag, resolve, reject };
            this.waiters.push(w);
            w.timer = this.setTimeout(() => {
                const i = this.waiters.indexOf(w);
                if (i >= 0) { this.waiters.splice(i, 1); reject(new Error(`AURA timeout type=0x${type.toString(16)} tag=0x${tag.toString(16)}`)); }
            }, timeoutMs);
        });
    }
    rejectAll(err) {
        for (const w of this.waiters.splice(0)) { clearTimeout(w.timer); w.reject(err); }
    }
}

class AuraBridge {
    constructor(adapter, cfg) {
        this.adapter = adapter;
        this.cfg = cfg;
        this.vid = parseInt(cfg.vid, 16);
        this.pid = parseInt(cfg.pid, 16);
        this.nonceState = {};
        this._dbgBuf = [];
        this.dbg = (line) => {
            const full = `[soap-debug] ${line}`;
            if (this.log) this.log(full); else this._dbgBuf.push(full);
        };
        this.sock = null;
        this.reader = new LinkReader();
        this.reader.onMsg = m => this.onMsg(m);
        this.tcpServer = null;
        this.client = null;
        this.inTag = 0; this.outTag = 0; this.ctrlN = 0;
        this.inPosted = 0; this.outPending = new Map();
        this.stopped = false; this.healthTimer = null; this.reconnectTimer = null;
        this.stats = { rx: 0, tx: 0, sessions: 0 };
        this.restarts = 0; this._lastRestart = 0; this._foreignSince = 0;
        this.layout = null;
    }

    log(msg) { this.adapter.log.info(msg); }

    // Byte-Counter max. 1x/s in die DB schreiben (sonst State-Spam bei jedem Paket)
    flushStats(stateId, key) {
        const now = Date.now();
        if (!this._statsFlush || now - this._statsFlush > 1000) {
            this._statsFlush = now;
            this.adapter.setState(stateId, this.stats[key], true);
        }
    }

    async soap(action, args) {
        // novag-master: GetListInfo/GetDeviceByIndex laufen ANONYM (ohne Auth, HTTP 200),
        // nur ConnectDevice/DisconnectDevice brauchen Digest. Ohne Cred entfaellt der
        // 401-Challenge-Umweg komplett.
        const READ = action === 'GetListInfo' || action === 'GetDeviceByIndex' || action === 'GetVersion';
        return soapCall(this.cfg.box, READ ? '' : this.cfg.user, READ ? '' : this.cfg.password, action, args, this.nonceState, this.dbg);
    }

    async findDevice() {
        const li = await this.soap('GetListInfo', {});
        if (li && li._fault) throw new Error(`GetListInfo SOAP fault (aurad possibly not ready)`);
        const n = parseInt(li.NewNumber || '0', 10);
        const list = [];
        for (let i = 0; i < n; i++) list.push(await this.soap('GetDeviceByIndex', { NewIndex: i }));
        for (const d of list) {
            // FRITZ!Box liefert VID/PID in NewHardwareId als "0x10C4;0xEA60;0x0100"
            const hw = (d.NewHardwareId || '').toLowerCase();
            const m = hw.match(/0x([0-9a-f]+);0x([0-9a-f]+)/);
            const id = m ? `${m[1]}:${m[2]}` : (d.NewDeviceId || '').toLowerCase();
            if (id === `${this.cfg.vid.toLowerCase()}:${this.cfg.pid.toLowerCase()}`) {
                if (this.cfg.serial && d.NewSerialNumber && d.NewSerialNumber !== this.cfg.serial) continue;
                return { handle: d.NewDeviceHandle, status: d.NewStatus, clientIp: d.NewClientIP, name: d.NewDeviceName, list };
            }
        }
        return { notFound: true, list };
    }

    // Auto-Recovery: USB-Fernanschluss ueber Web-API kurz aus/an, damit die Box
    // ein haengendes/belegtes Geraet freigibt. Rate-Limit via restartMinInterval.
    async restartAura(reason) {
        const minGap = (Number(this.cfg.restartMinInterval) || 60) * 1000;
        const wait = this._lastRestart + minGap - Date.now();
        if (wait > 0) {
            this.log(`restart requested (${reason}), Rate-Limit: warte ${Math.round(wait / 1000)}s`);
            await new Promise(r => this.setTimeout(r, wait));
        }
        this.log(`restart USB remote port via web API: ${reason}`);
        this._lastRestart = Date.now();
        this.restarts++;
        this.adapter.setState('info.restarts', this.restarts, true);
        const web = new FritzWeb(this.cfg.box, this.cfg.user, this.cfg.password);
        try {
            const before = await web.getAura();
            await web.setAura({ enabled: '0' });
            // bis zu 20s warten bis aurad nicht mehr antwortet
            for (let i = 0; i < 20; i++) {
                let alive = true;
                try { await this.soap('GetListInfo', {}); } catch (e) { alive = false; }
                if (!alive) break;
                await new Promise(r => this.setTimeout(r, 1000));
            }
            await new Promise(r => this.setTimeout(r, 2000));
            await web.setAura({ enabled: '1' });
            this.log('USB-Fernanschluss wieder eingeschaltet');
        } finally {
            await web.logout();
        }
    }

    async start() {
        this.stopped = false;
        if (this.cfg.password && this.cfg.password.startsWith('$/')) {
            try { this.cfg.password = this.adapter.decrypt(this.cfg.password); }
            catch (e) { this.log('decrypt(password) failed: ' + e.message); }
        }
        for (const l of this._dbgBuf.splice(0)) this.log(l);
        this.log(`cfg-Check: user=${JSON.stringify(this.cfg.user)} pwlen=${this.cfg.password ? this.cfg.password.length : 0} pwEncrypted=${String(this.cfg.password || '').startsWith('$/')}`);
        // TCP server for local clients (e.g. Zigbee2MQTT) first
        this.tcpServer = net.createServer(sock => this.onClient(sock));
        await new Promise((res, rej) => {
            this.tcpServer.once('error', rej);
            this.tcpServer.listen(Number(this.cfg.listenPort) || 9100, '0.0.0.0', res);
        });
        this.log(`local TCP port ${Number(this.cfg.listenPort) || 9100} listening`);
        // register the used TCP port with the controller (js-controller >= 8), must never block startup
        try {
            const port = Number(this.cfg.listenPort) || 9100;
            if (this.adapter.supportsFeature && this.adapter.supportsFeature('CONTROLLER_USED_RESOURCES') && this.adapter.registerUsedResource) {
                await this.adapter.registerUsedResource('tcpPort', { port, bind: '0.0.0.0' });
            }
        } catch (e) { this.log.warn(`registerUsedResource failed: ${e.message}`); }
        this.adapter.setState('info.connection', false, true);
        this.adapter.setState('info.client', false, true);
        this.connectLoop();
    }

    onClient(sock) {
        if (this.client) { try { this.client.destroy(); } catch (e) {} }
        this.client = sock;
        this.adapter.setState('info.client', true, true);
        this.log(`TCP-Client connected: ${sock.remoteAddress}:${sock.remotePort}`);
        sock.on('data', d => {
            this.stats.tx += d.length;
            this.flushStats('info.txBytes', 'tx');
            if (this.sock && !this.stopped) {
                this.outTag = (this.outTag % TAG_OUT_SPAN) + 1;
                const tag = this.outTag;
                this.outPending.set(tag, Date.now());
                this.sock.write(bulkOut(tag, this.pipeOut(), d));
            }
        });
        sock.on('close', () => {
            if (this.client === sock) { this.client = null; this.adapter.setState('info.client', false, true); this.log('TCP client disconnected'); }
        });
        sock.on('error', () => {});
    }

    pipeOut() { return this.layout ? this.layout.pipeOut : 0x21; }
    pipeIn() { return this.layout ? this.layout.pipeIn : 0xA1; }

    async connectLoop() {
        while (!this.stopped) {
            try {
                await this.session();
            } catch (e) {
                if (!this.stopped) this.log(`session ended: ${e.message}`);
            }
            if (!this.stopped) {
                this.adapter.setState('info.connection', false, true);
                this.adapter.setState('info.status', 'waiting for device...', true);
                await new Promise(r => { this.reconnectTimer = this.setTimeout(r, 5000); });
            }
        }
    }

    async session() {
        let dev;
        try {
            dev = await this.findDevice();
        } catch (e) {
            // aurad antwortet nicht auf SOAP -> USB-Fernanschluss evtl. aus oder aurad gehaengt
            this.adapter.setState('info.status', `SOAP error: ${e.message}`, true);
            await this.restartAura(`aurad antwortet nicht (${e.message.slice(0, 60)})`);
            throw e;
        }
        if (dev.notFound) {
            this.adapter.setState('info.status', 'USB device not found on box', true);
            throw new Error('device not offered');
        }
        if (dev.status !== '0') {
            const stealAfter = Number(this.cfg.stealAfter) || 0;
            const ourIp = await this.getOurIp();
            if (dev.clientIp && dev.clientIp === ourIp) {
                // eigene abgestuerzte Session haelt das Geraet noch -> freigeben
                this._foreignSince = 0;
                await this.restartAura(`Gerät noch an uns gebunden (${dev.clientIp}, Status ${dev.status})`);
            } else if (stealAfter > 0) {
                const now = Date.now();
                this._foreignSince = this._foreignSince || now;
                const held = (now - this._foreignSince) / 1000;
                if (held >= stealAfter) {
                    this._foreignSince = 0;
                    await this.restartAura(`Gerät ${Math.round(held)}s von ${dev.clientIp || '?'} belegt`);
                } else {
                    this.adapter.setState('info.status', `device in use by ${dev.clientIp || '?'},, takeover in ${Math.round(stealAfter - held)}s`, true);
                }
            } else {
                this.adapter.setState('info.status', `device in use (status ${dev.status}, client ${dev.clientIp || '?'})`, true);
            }
            throw new Error('device in use');
        }
        this._foreignSince = 0;
        // data link
        this.sock = net.createConnection({ host: this.cfg.box, port: AURA_PORT });
        this.sock.setNoDelay(true);
        const onErr = rej => rej;
        await new Promise((res, rej) => {
            this.sock.once('connect', res);
            this.sock.once('error', e => { try { this.sock.destroy(); } catch (x) {} rej(e); });
        });
        this.reader = new LinkReader();
        this.reader.onMsg = m => this.onMsg(m);
        this.sock.on('data', c => this.reader.feed(c));
        this.sock.on('close', () => this.teardown());
        this.sock.on('error', () => this.teardown());

        const ackP = this.reader.request(T_HELLO | REPLY, NO_TAG);
        ackP.catch(() => {}); // unhandled-rejection-Schutz; race unten konsumiert ggf. noch
        this.sock.write(hello());
        // ConnectDevice muss vom selben IPv4 kommen wie die TCP-Verbindung;
        // 300 ms warten stellt sicher, dass die Box die TCP-Verbindung geparkt hat.
        await new Promise(r => this.setTimeout(r, 300));
        for (let attempt = 0; attempt < 5; attempt++) {
            try {
                await this.soap('ConnectDevice', { NewDeviceHandle: dev.handle });
                break;
            } catch (e) {
                if (attempt === 4) throw e;
                this.log(`ConnectDevice Versuch ${attempt + 1} fehlgeschlagen (${e.message.slice(0, 60)}), Retry in ${(attempt + 1) * 2}s`);
                await new Promise(r => this.setTimeout(r, (attempt + 1) * 2000));
            }
        }
        const ack = await Promise.race([ackP, new Promise((_, rej) => this.setTimeout(() => rej(new Error('HELLO-ACK timeout')), 10000))]);
        if (ack.status !== 0 || ack.raw.length < 36) throw new Error(`unexpected hello ack (status=${ack.status}, len=${ack.raw.length})`);
        const maxOut = Math.min(ack.raw.readUInt16LE(32) || 4096, 8192);
        this.maxCtrl = ack.raw.readUInt16LE(34) || 255;
        this.log(`AURA-Session aufgebaut: Handle ${dev.handle}, max_out=${maxOut}`);

        this.layout = await this.readLayout();
        await this.reader.request(this.send(setConfig(TAG_SETUP + 1, 1)), T_SET_CONFIG | REPLY, 5000).catch(() => {});
        await new Promise(r => this.setTimeout(r, 300));
        for (const [tag, ep] of [[TAG_SETUP + 2, this.layout.epOut], [TAG_SETUP + 3, this.layout.epIn]]) {
            this.sock.write(epReset(tag, ep));
            await new Promise(r => this.setTimeout(r, 200));
        }
        await this.lineSetup();
        this.stats.sessions++;
        this.inPosted = 0;
        for (let i = 0; i < 4; i++) this.postIn();
        this.adapter.setState('info.connection', true, true);
        this.adapter.setState('info.status', `connected: ${dev.name || 'USB device'} (${this.cfg.vid}:${this.cfg.pid})`, true);
        this.log(`Bridge ready on port ${Number(this.cfg.listenPort) || 9100}`);

        // health monitor
        this.healthTimer = this.setInterval(() => this.healthCheck(), 10000);
        // wait until socket closes
        await new Promise(res => { this.sock.once('close', res); this._sessionEnd = res; });
    }

    send(buf) { this.sock.write(buf); return buf.readUInt16LE(4); }

    // eigene IP, die die Box als AURA-Client meldet (novag: our_ip)
    getOurIp() {
        if (this._ourIp) return Promise.resolve(this._ourIp);
        return new Promise(resolve => {
            const s = net.createConnection({ host: this.cfg.box, port: AURA_PORT }, () => {
                const ip = s.localAddress;
                s.destroy();
                this._ourIp = ip;
                resolve(ip);
            });
            s.on('error', () => resolve(null));
            s.setTimeout(5000, () => { s.destroy(); resolve(null); });
        });
    }

    async readLayout() {
        const head = await this.ctrl(0x80, 6, 0x0200, 0, 9);
        if (head.length < 9 || head[1] !== 2) throw new Error('bad config descriptor');
        const total = head.readUInt16LE(2);
        const cfg = await this.ctrl(0x80, 6, 0x0200, 0, Math.min(total, this.maxCtrl || 255));
        return this.parseLayout(cfg);
    }

    parseLayout(cfg) {
        // erstes Bulk-OUT (addr ohne 0x80) und Bulk-IN (addr mit 0x80) suchen + Control-Interface
        let epOut = 0x01, epIn = 0x81, ctrlIf = 0;
        for (let i = 0; i + 7 <= cfg.length; i++) {
            if (cfg[i] === 5 && cfg[i + 1] === 0x07) { // endpoint descriptor
                const addr = cfg[i + 2], attr = cfg[i + 3];
                if ((attr & 3) === 2 && (addr & 0x80) === 0) epOut = addr;
                if ((attr & 3) === 2 && (addr & 0x80) !== 0) epIn = addr;
            }
            if (cfg[i] === 4 && cfg[i + 1] === 0x04) ctrlIf = cfg[i + 2]; // interface descriptor
        }
        return { epOut, epIn, pipeOut: ((2 & 3) << 4) | epOut, pipeIn: ((2 & 3) << 4) | epIn, ctrlIf };
    }

    async ctrl(bm, req, value, index, length = 0, data = Buffer.alloc(0)) {
        this.ctrlN = (this.ctrlN + 1) & 0x0FFF;
        const tag = TAG_CTRL + this.ctrlN;
        const p = this.reader.request(T_CONTROL | REPLY, tag, 5000);
        this.sock.write(control(tag, bm, req, value, index, length, data));
        const m = await p;
        if (m.status !== ST_OK) throw new Error(`control failed status 0x${m.status.toString(16)}`);
        return m.data;
    }

    async lineSetup() {
        const L = this.layout, ifc = L.ctrlIf, baud = this.cfg.baud;
        // generisch: CDC SET_LINE_CODING (funktioniert für die meisten Sticks)
        try {
            const line = Buffer.alloc(7);
            line.writeUInt32LE(baud, 0); line[4] = 0; line[5] = 0; line[6] = 8;
            await this.ctrl(0x21, 0x20, 0, ifc, 0, line);
        } catch (e) {
            this.log(`SET_LINE_CODING fehlgeschlagen (${e.message}) — fahre ohne fort`);
        }
    }

    postIn() {
        this.inTag = (this.inTag + 1) % TAG_IN_SPAN;
        this.inPosted++;
        this.sock.write(bulkIn(TAG_IN_BASE + this.inTag, this.pipeIn(), MAX_BULK_IN));
    }

    onMsg(m) {
        if (m.type === (T_BULK_IN | REPLY)) {
            if (m.status === ST_OK || m.status === ST_MORE) {
                const data = m.data;
                if (data.length) {
                    this.stats.rx += data.length;
                    this.flushStats('info.rxBytes', 'rx');
                    if (this.client) this.client.write(data);
                }
                if (m.status === ST_OK) { this.inPosted--; this.postIn(); }
            } else {
                this.inPosted--; this.postIn();
            }
        } else if (m.type === (T_BULK_OUT | REPLY)) {
            this.outPending.delete(m.tag);
            if (m.status !== ST_OK) this.teardown();
        }
    }

    async healthCheck() {
        if (!this.sock || this.stopped) return;
        try {
            this.ctrlN = (this.ctrlN + 1) & 0x0FFF;
            const tag = TAG_HEALTH + this.ctrlN;
            const p = this.reader.request(T_CONTROL | REPLY, tag, 5000);
            this.sock.write(control(tag, 0x80, 6, 0x0100, 0, 18));
            await p;
        } catch (e) { this.teardown(); }
    }

    teardown() {
        if (this.healthTimer) { clearInterval(this.healthTimer); this.healthTimer = null; }
        if (this.reader) this.reader.rejectAll(new Error('AURA connection closed'));
        if (this.sock) { try { this.sock.destroy(); } catch (e) {} this.sock = null; }
        this.adapter.setState('info.connection', false, true);
        // WICHTIG (novag aura_bridge.py): nach einem Verbindungsabbruch NIEMALS
        // DisconnectDevice senden — das haengt den aurad auf der Box. Stattdessen
        // beim naechsten session()-Lauf via restartAura freigeben.
        if (this._sessionEnd) { const r = this._sessionEnd; this._sessionEnd = null; r(); }
    }

    stop() {
        this.stopped = true;
        if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
        this.teardown();
        if (this.tcpServer) { try { this.tcpServer.close(); } catch (e) {} }
        if (this.client) { try { this.client.destroy(); } catch (e) {} }
    }
}

let adapter;
let bridge;

function startAdapter(options = {}) {
    options = Object.assign({}, options);
    adapter = utils.adapter(Object.assign({}, options, {
        name: 'fritzbox-usb',
        ready: () => {
            bridge = new AuraBridge(adapter, adapter.config);
            bridge.start().catch(e => adapter.log.error(`start error: ${e.message}`));
        },
        unload: callback => { if (bridge) bridge.stop(); callback(); }
    }));
}

if (require.main !== module) {
    module.exports = startAdapter;
} else {
    startAdapter();
}
