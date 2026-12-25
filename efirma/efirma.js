/* e.firma del SAT (.cer + .key + contraseña) para firmar PDF.
   Todo ocurre en este navegador: la llave privada y la contraseña no se guardan ni se envían a ningún lado.
   Firma PAdES básica (adbe.pkcs7.detached, SHA-256) agregada al final del PDF sin tocar lo anterior; DocMDP P=1: no admite cambios. */
window.EFIRMA = (() => {
  const F = window.forge, A = F.asn1, U = A.Class.UNIVERSAL, CX = A.Class.CONTEXT_SPECIFIC, T = A.Type;
  const bin = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 32768) s += String.fromCharCode.apply(null, u8.subarray(i, i + 32768)); return s; };
  const u8 = s => { const r = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) r[i] = s.charCodeAt(i) & 255; return r; };
  const hex = u => Array.from(u, b => b.toString(16).padStart(2, '0')).join('');
  const utf = v => { try { return decodeURIComponent(escape(v)); } catch (_) { return v; } };
  const deB64 = t => { const m = /-----BEGIN [^-]+-----([\s\S]+?)-----END/.exec(t); return m ? F.util.decode64(m[1].replace(/\s+/g, '')) : t; };
  const falla = (m, campo) => Object.assign(new Error(m), { campo });
  const der = (n) => A.toDer(n).getBytes();

  /* ---------- Certificado (.cer) ---------- */
  function leerCer(buf) {
    let raw = deB64(bin(new Uint8Array(buf))), nodo, cert;
    try { nodo = A.fromDer(raw, { decodeBitStrings: false }); cert = F.pki.certificateFromAsn1(A.fromDer(raw)); } catch (_) { throw falla('Ese archivo no es un certificado .cer válido.', 'cer'); }
    const de = (l, oid) => { const x = l.find(a => a.type === oid); return x ? utf(String(x.value || '')).trim() : ''; };
    const s = cert.subject.attributes, e = cert.issuer.attributes, ku = cert.getExtension('keyUsage') || {};
    const ids = de(s, '2.5.4.45').split('/').map(x => x.trim()), serieHex = cert.serialNumber.replace(/^0+(?=.)/, '');
    /* El número de certificado del SAT viene como dígitos en ASCII (30 30 30 31… = 0001…) */
    const serie = /^(3[0-9])+$/.test(serieHex) ? serieHex.replace(/3([0-9])/g, '$1') : serieHex.toUpperCase();
    const emisor = de(e, '2.5.4.10') || de(e, '2.5.4.3');
    return {
      cert, nodo, serie, rfc: (ids[0] || '').toUpperCase(), rfcRep: (ids[1] || '').toUpperCase(), curp: de(s, '2.5.4.5').replace(/^\/\s*/, '').toUpperCase(),
      nombre: (de(s, '2.5.4.3') || de(s, '2.5.4.41') || de(s, '2.5.4.10')).toUpperCase(), emisor,
      desde: cert.validity.notBefore.getTime(), hasta: cert.validity.notAfter.getTime(),
      sello: !!de(s, '2.5.4.11') || (ku.id && !ku.keyAgreement && !ku.dataEncipherment && !ku.keyEncipherment),
      sat: /ADMINISTRACI[OÓ]N TRIBUTARIA|\bSAT\b/i.test(emisor + ' ' + de(e, '2.5.4.3'))
    };
  }
  function revisar(c, ahora) {
    const t = ahora || Date.now();
    if (!c.sat) throw falla('El certificado no lo emitió el SAT.', 'cer');
    if (c.sello) throw falla('Ese es un Certificado de Sello Digital (para facturas). Usa el de tu e.firma.', 'cer');
    if (t < c.desde) throw falla('El certificado todavía no es vigente. Revisa la fecha de tu equipo.', 'cer');
    if (t > c.hasta) throw falla('Tu e.firma venció el ' + new Date(c.hasta).toLocaleDateString('es-MX') + '. Renuévala en el SAT.', 'cer');
    return c;
  }
  /* ---------- Llave (.key) + contraseña ---------- */
  function abrirLlave(buf, pass, c) {
    const raw = deB64(bin(new Uint8Array(buf))); let caja, info = null, llave;
    try { caja = A.fromDer(raw); } catch (_) { throw falla('Ese archivo no es una llave privada .key válida.', 'key'); }
    if (!(caja.value && caja.value.length === 2 && caja.value[1].type === T.OCTETSTRING)) throw falla('Ese archivo no es la llave .key de tu e.firma.', 'key');
    try { info = F.pki.decryptPrivateKeyInfo(caja, F.util.encodeUtf8(pass)); } catch (_) { info = null; }
    if (info) try { llave = F.pki.privateKeyFromAsn1(info); } catch (_) { llave = null; }
    if (!llave) throw falla('La contraseña no corresponde a esa llave.', 'pass');
    if (llave.n.compareTo(c.cert.publicKey.n) !== 0) throw falla('La llave .key no corresponde a ese certificado .cer.', 'key');
    return llave;
  }
  function sellar(llave, texto) { const md = F.md.sha256.create(); md.update(texto, 'utf8'); return F.util.encode64(llave.sign(md)); }
  const oid = o => A.create(U, T.OID, false, A.oidToDer(o).getBytes());
  const seq = (...v) => A.create(U, T.SEQUENCE, true, v), set = (...v) => A.create(U, T.SET, true, v);
  const alg = o => seq(oid(o), A.create(U, T.NULL, false, ''));
  const OID = { data: '1.2.840.113549.1.7.1', signed: '1.2.840.113549.1.7.2', sha256: '2.16.840.1.101.3.4.2.1', rsa: '1.2.840.113549.1.1.1', ct: '1.2.840.113549.1.9.3', md: '1.2.840.113549.1.9.4', st: '1.2.840.113549.1.9.5', sc2: '1.2.840.113549.1.9.16.2.47' };
  /* CMS con el certificado y su emisor tal cual vienen en el .cer (sin volver a codificarlos) */
  function cms(resumen, c, llave, fecha) {
    const tbs = c.nodo.value[0].value, i = tbs[0].tagClass === CX ? 1 : 0, serie = tbs[i], emisor = tbs[i + 2], cDer = der(c.nodo);
    const hc = F.md.sha256.create(); hc.update(cDer);
    const at = (o, v) => seq(oid(o), set(v));
    const attrs = [at(OID.ct, oid(OID.data)), at(OID.st, A.create(U, T.UTCTIME, false, A.dateToUtcTime(fecha))), at(OID.md, A.create(U, T.OCTETSTRING, false, bin(resumen))),
      at(OID.sc2, seq(seq(seq(A.create(U, T.OCTETSTRING, false, hc.digest().getBytes())))))].map(n => [der(n), n]).sort((a, b) => a[0].length - b[0].length || (a[0] < b[0] ? -1 : 1)).map(x => x[1]);
    const md = F.md.sha256.create(); md.update(der(A.create(U, T.SET, true, attrs)));
    const firma = llave.sign(md);
    const uno = A.create(U, T.INTEGER, false, A.integerToDer(1).getBytes());
    const si = seq(uno, seq(emisor, serie), alg(OID.sha256), A.create(CX, 0, true, attrs), alg(OID.rsa), A.create(U, T.OCTETSTRING, false, firma));
    const sd = seq(A.create(U, T.INTEGER, false, A.integerToDer(1).getBytes()), set(alg(OID.sha256)), seq(oid(OID.data)), A.create(CX, 0, true, [c.nodo]), set(si));
    return der(seq(oid(OID.signed), A.create(CX, 0, true, [sd])));
  }
  /* ---------- PDF ---------- */
  const lit = t => { const s = '\u00fe\u00ff' + Array.from(String(t || '')).map(c => { const n = c.charCodeAt(0); return String.fromCharCode(n >> 8, n & 255); }).join(''); return '<' + F.util.bytesToHex(s) + '>'; };
  const fechaPdf = d => { const p = n => String(n).padStart(2, '0'), z = -d.getTimezoneOffset(), s = z < 0 ? '-' : '+', a = Math.abs(z); return `(D:${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}${s}${p(a / 60 | 0)}'${p(a % 60)}')`; };
  function objeto(s, n) {
    const re = new RegExp('(?:^|[\\r\\n])' + n + ' 0 obj\\b', 'g'); let m, u = null; while ((m = re.exec(s))) u = m; if (!u) throw new Error('El PDF no se pudo preparar para la firma.');
    const a = u.index + u[0].length, b = s.indexOf('endobj', a), t = s.slice(a, b); if (/\bstream\b/.test(t)) throw new Error('El PDF no se pudo preparar para la firma.'); return t.trim();
  }
  const HUECO = 24000;
  async function sha256(u) { return new Uint8Array(await crypto.subtle.digest('SHA-256', u)); }
  async function firmarPDF(pdf, c, llave, o) {
    o = o || {}; const s = bin(pdf), fecha = o.fecha || new Date();
    const cola = s.slice(-2048), sx = /startxref\s+(\d+)\s+%%EOF\s*$/.exec(cola), tr = s.slice(s.lastIndexOf('trailer')), raiz = /\/Root\s+(\d+)\s+0\s+R/.exec(tr), tam = /\/Size\s+(\d+)/.exec(tr), inf = /\/Info\s+\d+\s+0\s+R/.exec(tr);
    if (!sx || !raiz || !tam) throw new Error('El PDF no se pudo preparar para la firma.');
    const cat = objeto(s, raiz[1]), pags = /\/Pages\s+(\d+)\s+0\s+R/.exec(cat), kids = pags && /\/Kids\s*\[\s*([^\]]+)\]/.exec(objeto(s, pags[1])), pag = kids && +kids[1].trim().split(/\s+/).slice(-3)[0];
    if (!pag) throw new Error('El PDF no se pudo preparar para la firma.');
    const pg = objeto(s, pag), n0 = +tam[1], nS = n0, nW = n0 + 1; if (/\/Annots/.test(pg) || /\/AcroForm/.test(cat)) throw new Error('El PDF ya trae una firma.');
    const mete = (t, x) => t.replace(/>>\s*$/, ' ' + x + '\n>>'), BR = '/ByteRange [0 ********** ********** **********]';
    let out = s.endsWith('\n') ? '' : '\n'; const pos = {}, base = s.length, pon = (n, t) => { pos[n] = base + out.length; out += `${n} 0 obj\n${t}\nendobj\n`; };
    pon(raiz[1], mete(cat, `/Perms << /DocMDP ${nS} 0 R >> /AcroForm << /Fields [${nW} 0 R] /SigFlags 3 >>`));
    pon(pag, mete(pg, `/Annots [${nW} 0 R]`));
    pon(nW, `<< /Type /Annot /Subtype /Widget /FT /Sig /T ${lit('eFirma')} /V ${nS} 0 R /P ${pag} 0 R /Rect [0 0 0 0] /F 132 >>`);
    pon(nS, `<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached\n${BR}\n/Contents <${'0'.repeat(HUECO)}>\n/M ${fechaPdf(fecha)} /Name ${lit(c.nombre)} /Reason ${lit(o.motivo || 'Documento médico firmado con e.firma')}${o.lugar ? ' /Location ' + lit(o.lugar) : ''}\n/Reference [<< /Type /SigRef /TransformMethod /DocMDP /TransformParams << /Type /TransformParams /P 1 /V /1.2 >> >>] >>`);
    const x0 = base + out.length, ns = Object.keys(pos).map(Number).sort((a, b) => a - b);
    out += 'xref\n' + ns.map(n => `${n} 1\n${String(pos[n]).padStart(10, '0')} 00000 n \n`).join('') + `trailer\n<< /Size ${n0 + 2} /Root ${raiz[1]} 0 R ${inf ? inf[0] : ''} /Prev ${sx[1]} >>\nstartxref\n${x0}\n%%EOF\n`;
    let todo = s + out; const a = todo.indexOf('/Contents <', pos[nS]) + 10, b = a + HUECO + 2, br = `/ByteRange [0 ${a} ${b} ${todo.length - b}]`, ib = todo.indexOf(BR, pos[nS]);
    todo = todo.slice(0, ib) + br.padEnd(BR.length) + todo.slice(ib + BR.length);
    const bytes = u8(todo), parte = new Uint8Array(bytes.length - HUECO - 2); parte.set(bytes.subarray(0, a)); parte.set(bytes.subarray(b), a);
    const sello = F.util.bytesToHex(cms(await sha256(parte), c, llave, fecha)); if (sello.length > HUECO) throw new Error('El certificado es demasiado grande.');
    for (let i = 0; i < sello.length; i++) bytes[a + 1 + i] = sello.charCodeAt(i);
    const v = await verificar(bytes); if (!v.ok) throw new Error('La firma no pasó la comprobación final; no se guardó nada.');
    return bytes;
  }
  /* Comprueba que el PDF no cambió desde que se firmó y que la firma corresponde al certificado que trae */
  async function verificar(bytes) {
    try {
      const s = bin(bytes), m = [...s.matchAll(/\/ByteRange \[0 (\d+) (\d+) (\d+)\s*\]/g)].pop(); if (!m) return { ok: false, motivo: 'sin firma' };
      const a = +m[1], b = +m[2], l = +m[3]; if (b + l !== bytes.length) return { ok: false, motivo: 'se agregó algo después de firmar' };
      const parte = new Uint8Array(a + l); parte.set(bytes.subarray(0, a)); parte.set(bytes.subarray(b, b + l), a);
      const p7 = A.fromDer(F.util.hexToBytes(s.slice(a + 1, b - 1).replace(/(00)+$/, z => z)), { decodeBitStrings: false, parseAllBytes: false }), sd = p7.value[1].value[0].value;
      const cert = F.pki.certificateFromAsn1(A.fromDer(der(sd[3].value[0]))), si = sd[4].value[0].value, at = si[3].value;
      const md0 = at.find(x => A.derToOid(x.value[0].value) === OID.md).value[1].value[0].value, md = F.md.sha256.create(); md.update(der(A.create(U, T.SET, true, at)));
      const igual = md0 === bin(await sha256(parte)); let firma = false; try { firma = cert.publicKey.verify(md.digest().getBytes(), si[5].value); } catch (_) { }
      return { ok: igual && firma, motivo: igual ? (firma ? '' : 'la firma no corresponde') : 'el contenido cambió' };
    } catch (e) { return { ok: false, motivo: 'no se pudo leer la firma' }; }
  }
  return { leerCer, revisar, abrirLlave, sellar, firmarPDF, verificar, sha256, hex };
})();
