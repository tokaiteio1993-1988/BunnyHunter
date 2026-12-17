#Requires -Version 5.1
Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Modulo 'reportannex' de BunnyHunter (DFIR Toolkit) - Observaciones del tecnico y anexos del informe HTML.
.DESCRIPTION
    Genera las secciones 28 y 29. El tecnico puede escribir observaciones y adjuntar archivos (nmap, Procmon, capturas,
    registros) desde el propio informe, sin conexion, y guardar una COPIA con todo incluido. El informe original no cambia,
    por lo que su SHA-256 sigue siendo valido. Los ejecutables nunca se incrustan: solo se anota su nombre, tamano y hash.
#>

$Script:BHAnnexMaxEmbedBytes = 10485760
$Script:BHAnnexMaxTotalBytes = 31457280

function ConvertTo-BHScriptSafeJson {
    # JSON apto para incrustar en <script>: ASCII puro y sin '<', '>' ni '&'
    param($InputObject)
    if ($null -eq $InputObject) { return '{}' }
    $json = ConvertTo-Json -InputObject $InputObject -Depth 6 -Compress
    if ([string]::IsNullOrEmpty($json)) { return '{}' }
    return [regex]::Replace($json, '[^\x20-\x7E]|[<>&]', [System.Text.RegularExpressions.MatchEvaluator] { param($m) ('\u{0:x4}' -f [int]$m.Value[0]) })
}

function Get-BHAnnexRecords {
    <#
    .SYNOPSIS
        Lee la carpeta annexes de la sesion. Cualquier archivo que se copie ahi se incluye en el siguiente informe.
    #>
    [CmdletBinding()]
    param()

    $records = New-Object System.Collections.Generic.List[object]
    $dir = [string]$Script:BHSession.AnnexDir
    if ([string]::IsNullOrWhiteSpace($dir) -or -not (Test-Path -LiteralPath $dir -PathType Container)) { return @() }
    $allFiles = try {
        @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction Stop | Sort-Object Name)
    }
    catch {
        $null = Write-BHError -Code 'BH-1902' -AutoResolveCode -Context $dir -ErrorObject $_ -SilentConsole -AuditModule 'reportannex' -TargetArtifact $dir -RecordIncompleteCoverage
        return @()
    }
    if ($allFiles.Count -gt 100) {
        Add-BHIncompleteCoverageRecord -Target $dir -Reason ("La carpeta annexes contiene {0} archivos; se incrustan los primeros 100 por limite del informe HTML." -f $allFiles.Count) -Module 'reportannex'
        $allFiles = @($allFiles | Select-Object -First 100)
    }
    $scriptExts = if (Test-Path -LiteralPath 'variable:Script:BHScriptExtensions') { @($Script:BHScriptExtensions) } else { @('.cmd', '.bat', '.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse', '.hta', '.wsf') }
    $total = [long]0
    foreach ($f in $allFiles) {
        try {
            $hash = Get-BHFileSha256 -FilePath $f.FullName -ModuleName 'reportannex'
            $hdr = Get-BHFileMagicAndPeInfo -FilePath $f.FullName
            $isExec = ($hdr.DetectedType -like 'PE_*' -or $f.Extension -in @('.exe', '.dll', '.sys', '.scr', '.com', '.pif', '.msi', '.lnk') -or $f.Extension -in $scriptExts)
            $embed = (-not $isExec -and $f.Length -le $Script:BHAnnexMaxEmbedBytes -and ($total + $f.Length) -le $Script:BHAnnexMaxTotalBytes)
            $data = ''
            $note = ''
            if ($embed) {
                try {
                    $data = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($f.FullName))
                    $total += $f.Length
                }
                catch {
                    $errRead = Write-BHError -Code 'BH-1902' -AutoResolveCode -Context $f.Name -ErrorObject $_ -SilentConsole -AuditModule 'reportannex' -TargetArtifact $f.FullName -RecordIncompleteCoverage
                    $note = ("No se pudo incrustar el contenido ({0}); consulte el archivo en la carpeta annexes." -f $errRead.Code)
                }
            }
            elseif ($isExec) { $note = 'Ejecutable o script: no se incrusta por seguridad. Consulte el archivo en la carpeta annexes de la sesion.' }
            else { $note = 'Archivo grande: no se incrusta. Consulte el archivo en la carpeta annexes de la sesion.' }
            $records.Add(@{ name = $f.Name; size = [long]$f.Length; sha256 = [string]$hash.Sha256; kind = [string]$hdr.DetectedType; desc = ''; added = $f.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'); data = $data; note = $note })
        }
        catch {
            $null = Write-BHError -Code 'BH-1902' -AutoResolveCode -Context ([string]$f.FullName) -ErrorObject $_ -SilentConsole -AuditModule 'reportannex' -TargetArtifact ([string]$f.FullName) -RecordIncompleteCoverage
        }
    }
    return $records.ToArray()
}

function New-BHTechnicianSectionHtml {
    [CmdletBinding()]
    param()

    $notes = New-Object System.Collections.Generic.List[object]
    foreach ($n in @($Script:BHSession.TechnicianNotes)) { if ($null -ne $n) { $notes.Add(@{ time = [string]$n.TimestampUtc; text = [string]$n.Text }) } }
    $payload = @{
        caseId     = [string]$Script:BHSession.CaseId
        sessionId  = [string]$Script:BHSession.SessionId
        technician = [string]$Script:BHSession.TechnicianName
        role       = ''
        verdict    = ''
        notes      = $notes.ToArray()
        annexes    = @(Get-BHAnnexRecords)
    }
    $json = ConvertTo-BHScriptSafeJson -InputObject $payload

    $markup = @'
<section id='sec-28' class='tech'>
    <h2>[28] Observaciones del T&eacute;cnico</h2>
    <div class='alert-info'>Este apartado lo escribe el t&eacute;cnico: recoge su criterio, no resultados de la herramienta. Lo que a&ntilde;ada aqu&iacute; solo existe en esta ventana hasta que pulse <strong>Guardar copia con mis cambios</strong>. El informe original no se modifica y su SHA-256 sigue siendo v&aacute;lido.</div>
    <div class='tech-grid'>
        <label>T&eacute;cnico<input id='bh-name' type='text' maxlength='120' autocomplete='off'></label>
        <label>Cargo o empresa<input id='bh-role' type='text' maxlength='160' autocomplete='off'></label>
    </div>
    <label>Valoraci&oacute;n final<textarea id='bh-verdict' rows='4'></textarea></label>
    <label for='bh-note'>Nueva observaci&oacute;n<textarea id='bh-note' rows='3'></textarea></label>
    <button type='button' id='bh-add-note'>A&ntilde;adir observaci&oacute;n</button>
    <div id='bh-notes' aria-live='polite'></div>
</section>
<section id='sec-29' class='tech'>
    <h2>[29] Anexos (nmap, Procmon, capturas de tr&aacute;fico, im&aacute;genes, registros)</h2>
    <div class='alert-info'>Los archivos se leen en este equipo; no se env&iacute;an a ning&uacute;n sitio. Hasta 10 MB por archivo (30 MB en total) se guardan dentro del informe. De los mayores, los ejecutables y los scripts solo se anotan nombre, tama&ntilde;o y SHA-256: entr&eacute;guelos aparte.</div>
    <label class='tech-drop' id='bh-drop'>Elija archivos o arr&aacute;strelos aqu&iacute;<input id='bh-files' type='file' multiple></label>
    <p id='bh-status' role='status'></p>
    <div id='bh-annexes'></div>
    <div class='tech-save'>
        <button type='button' id='bh-save' class='primary'>Guardar copia con mis cambios</button>
        <button type='button' id='bh-print'>Imprimir o guardar en PDF</button>
        <span id='bh-dirty'></span>
    </div>
    <noscript><div class='alert-warn'>El navegador tiene JavaScript desactivado: no se pueden a&ntilde;adir observaciones ni ver los anexos desde aqu&iacute;.</div></noscript>
</section>
'@

    $js = @'
(function () {
  'use strict';
  var MAX = 10485760, MAXTOTAL = 31457280;
  var $ = function (id) { return document.getElementById(id); };
  var holder = $('bh-tech-data');
  var S;
  try {
    S = JSON.parse(holder ? holder.textContent : '{}');
  } catch (e) {
    if ($('bh-status')) { $('bh-status').textContent = '[BH-1902] Error al leer los datos de observaciones/anexos del informe. Se inicia un bloque vac\u00edo.'; }
    S = { caseId: 'BunnyHunter', sessionId: '', technician: '', role: '', verdict: '', notes: [], annexes: [] };
  }
  if (!S || typeof S !== 'object') { S = { caseId: 'BunnyHunter', sessionId: '', technician: '', role: '', verdict: '', notes: [], annexes: [] }; }
  if (!Array.isArray(S.notes)) { S.notes = S.notes ? [S.notes] : []; }
  if (!Array.isArray(S.annexes)) { S.annexes = S.annexes ? [S.annexes] : []; }
  var dirty = false;
  function mark(v) { dirty = v; $('bh-dirty').textContent = v ? 'Hay cambios sin guardar.' : ''; }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) { e.className = cls; } if (text !== undefined) { e.textContent = text; } return e; }
  function size(n) { return n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : n >= 1024 ? (n / 1024).toFixed(1) + ' KB' : n + ' B'; }

  var K = [], i, c = 2, H0 = [];
  function frac(x) { return ((x - Math.floor(x)) * 4294967296) | 0; }
  while (K.length < 64) {
    var prime = true;
    for (i = 2; i * i <= c; i++) { if (c % i === 0) { prime = false; break; } }
    if (prime) { if (H0.length < 8) { H0.push(frac(Math.pow(c, 1 / 2))); } K.push(frac(Math.pow(c, 1 / 3))); }
    c++;
  }
  function Sha() { this.h = H0.slice(); this.b = new Uint8Array(64); this.n = 0; this.len = 0; this.w = new Int32Array(64); }
  Sha.prototype.block = function (p, o) {
    var w = this.w, h = this.h, t;
    for (t = 0; t < 16; t++) { w[t] = (p[o + t * 4] << 24) | (p[o + t * 4 + 1] << 16) | (p[o + t * 4 + 2] << 8) | p[o + t * 4 + 3]; }
    for (t = 16; t < 64; t++) {
      var x = w[t - 15], y = w[t - 2];
      w[t] = (w[t - 16] + ((x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ (x >>> 3)) + w[t - 7] + ((y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ (y >>> 10))) | 0;
    }
    var a = h[0], b = h[1], d = h[2], e = h[3], f = h[4], g = h[5], k = h[6], l = h[7];
    for (t = 0; t < 64; t++) {
      var t1 = (l + ((f >>> 6 | f << 26) ^ (f >>> 11 | f << 21) ^ (f >>> 25 | f << 7)) + ((f & g) ^ (~f & k)) + K[t] + w[t]) | 0;
      var t2 = (((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) + ((a & b) ^ (a & d) ^ (b & d))) | 0;
      l = k; k = g; g = f; f = (e + t1) | 0; e = d; d = b; b = a; a = (t1 + t2) | 0;
    }
    h[0] = h[0] + a | 0; h[1] = h[1] + b | 0; h[2] = h[2] + d | 0; h[3] = h[3] + e | 0; h[4] = h[4] + f | 0; h[5] = h[5] + g | 0; h[6] = h[6] + k | 0; h[7] = h[7] + l | 0;
  };
  Sha.prototype.update = function (p) {
    var o = 0; this.len += p.length;
    if (this.n) { while (o < p.length && this.n < 64) { this.b[this.n++] = p[o++]; } if (this.n === 64) { this.block(this.b, 0); this.n = 0; } }
    while (o + 64 <= p.length) { this.block(p, o); o += 64; }
    while (o < p.length) { this.b[this.n++] = p[o++]; }
  };
  Sha.prototype.hex = function () {
    var bits = this.len * 8, pad = new Uint8Array((this.n < 56 ? 64 : 128) - this.n);
    pad[0] = 128;
    for (var q = 0; q < 8; q++) { pad[pad.length - 1 - q] = Math.floor(bits / Math.pow(256, q)) & 255; }
    this.update(pad);
    return this.h.map(function (v) { return ('00000000' + (v >>> 0).toString(16)).slice(-8); }).join('').toUpperCase();
  };
  function bytesToB64(u) { var s = '', z = 32768; for (var q = 0; q < u.length; q += z) { s += String.fromCharCode.apply(null, u.subarray(q, q + z)); } return btoa(s); }
  function b64ToBytes(b) { var s = atob(b), u = new Uint8Array(s.length); for (var q = 0; q < s.length; q++) { u[q] = s.charCodeAt(q); } return u; }

  function drawNotes() {
    var box = $('bh-notes'); box.textContent = '';
    S.notes.forEach(function (n, ix) {
      var card = el('div', 'tech-note');
      card.appendChild(el('div', 'tech-meta', 'Observaci\u00f3n ' + (ix + 1) + ' \u00b7 ' + n.time));
      card.appendChild(el('div', 'tech-text', n.text));
      var del = el('button', 'small', 'Quitar'); del.type = 'button';
      del.onclick = function () { S.notes.splice(ix, 1); mark(true); drawNotes(); };
      card.appendChild(del); box.appendChild(card);
    });
  }
  function drawAnnexes() {
    var box = $('bh-annexes'); box.textContent = '';
    if (!S.annexes.length) { box.appendChild(el('div', 'empty-box', 'Todav\u00eda no hay anexos.')); return; }
    S.annexes.forEach(function (a, ix) {
      var card = el('div', 'tech-note');
      card.appendChild(el('h3', '', 'Anexo ' + (ix + 1) + ': ' + a.name));
      card.appendChild(el('div', 'tech-meta', size(a.size) + (a.kind ? ' \u00b7 ' + a.kind : '') + ' \u00b7 ' + a.added));
      card.appendChild(el('code', 'tech-hash', 'SHA-256 ' + a.sha256));
      var lab = el('label', '', 'Descripci\u00f3n'), inp = el('input'); inp.type = 'text'; inp.maxLength = 500; inp.value = a.desc || '';
      inp.oninput = function () { a.desc = inp.value; mark(true); };
      lab.appendChild(inp); card.appendChild(lab);
      if (a.note) { card.appendChild(el('div', 'alert-warn', a.note)); }
      if (a.data) {
        var ext = (a.name.split('.').pop() || '').toLowerCase();
        var img = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', bmp: 'image/bmp', webp: 'image/webp' }[ext];
        if (img) { var im = el('img', 'tech-img'); im.alt = a.desc || a.name; im.src = 'data:' + img + ';base64,' + a.data; card.appendChild(im); }
        else {
          try {
            var u = b64ToBytes(a.data), bad = 0, lim = Math.min(u.length, 4000), utf16 = u.length > 1 && u[0] === 255 && u[1] === 254;
            for (var q = 0; q < lim; q++) { if (u[q] === 0) { bad++; } }
            if (utf16 || bad === 0) {
              var d = el('details'), txt = new TextDecoder(utf16 ? 'utf-16le' : 'utf-8').decode(u);
              d.appendChild(el('summary', '', 'Ver contenido'));
              d.appendChild(el('pre', 'tech-pre', txt.length > 200000 ? txt.slice(0, 200000) + '\n[... recortado; descargue el archivo para verlo completo]' : txt));
              if (u.length < 60000) { d.open = true; }
              card.appendChild(d);
            }
          } catch (ePrev) {
            card.appendChild(el('div', 'alert-warn', '[BH-1902] No se pudo previsualizar el anexo en el navegador; use el bot\u00f3n Descargar.'));
          }
        }
        var dl = el('button', 'small', 'Descargar'); dl.type = 'button';
        dl.onclick = function () {
          try { saveBlob(new Blob([b64ToBytes(a.data)], { type: 'application/octet-stream' }), a.name); }
          catch (eDl) { $('bh-status').textContent = '[BH-1902] No se pudo descargar ' + a.name + ': ' + (eDl && eDl.message ? eDl.message : 'error del navegador'); }
        };
        card.appendChild(dl);
      }
      var del = el('button', 'small', 'Quitar'); del.type = 'button';
      del.onclick = function () { S.annexes.splice(ix, 1); mark(true); drawAnnexes(); };
      card.appendChild(del); box.appendChild(card);
    });
  }
  function saveBlob(blob, name) {
    try {
      var a = el('a'); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 30000);
    } catch (eSave) {
      $('bh-status').textContent = '[BH-1902] El navegador impidi\u00f3 guardar ' + name + ': ' + (eSave && eSave.message ? eSave.message : 'error');
    }
  }
  var busy = Promise.resolve();
  function addFile(f) {
    return new Promise(function (done) {
      try {
        var sha = new Sha(), step = 4194304, parts = [], total = S.annexes.reduce(function (t, a) { return t + (a.data ? a.size : 0); }, 0);
        var exec = /\.(exe|dll|sys|scr|com|pif|msi|lnk|cmd|bat|ps1|psm1|vbs|vbe|js|jse|hta|wsf)$/i.test(f.name), keep = !exec && f.size <= MAX && total + f.size <= MAXTOTAL;
        (function next(off) {
          try {
            if (off >= f.size) {
              var rec = { name: f.name, size: f.size, sha256: sha.hex(), kind: '', desc: '', added: new Date().toISOString().replace(/\.\d+Z/, 'Z'), data: '', note: '' };
              if (exec) { rec.note = 'Ejecutable o script: no se incrusta por seguridad. Entr\u00e9guelo aparte y compruebe su SHA-256.'; }
              else if (!keep) { rec.note = 'Supera el tama\u00f1o que cabe en el informe: entr\u00e9guelo aparte y compruebe su SHA-256.'; }
              else { var all = new Uint8Array(f.size), o = 0; parts.forEach(function (p) { all.set(p, o); o += p.length; }); rec.data = bytesToB64(all); }
              S.annexes.push(rec); mark(true); drawAnnexes(); $('bh-status').textContent = f.name + ' a\u00f1adido.'; done(); return;
            }
            var r = new FileReader();
            r.onload = function () {
              try {
                var p = new Uint8Array(r.result);
                if (off === 0 && p.length >= 2 && p[0] === 77 && p[1] === 90) { exec = true; keep = false; }
                sha.update(p); if (keep) { parts.push(p); }
                var pct = f.size > 0 ? Math.round(100 * Math.min(f.size, off + step) / f.size) : 100;
                $('bh-status').textContent = 'Calculando SHA-256 de ' + f.name + ': ' + pct + ' %';
                setTimeout(function () { next(off + step); }, 0);
              } catch (eLoad) {
                $('bh-status').textContent = '[BH-1902] Error al procesar ' + f.name + ': ' + (eLoad && eLoad.message ? eLoad.message : 'error interno');
                done();
              }
            };
            r.onerror = function () { $('bh-status').textContent = '[BH-1902] No se pudo leer ' + f.name + ' (puede estar bloqueado o sin permisos).'; done(); };
            r.onabort = function () { $('bh-status').textContent = '[BH-1902] Lectura cancelada para ' + f.name + '.'; done(); };
            r.readAsArrayBuffer(f.slice(off, off + step));
          } catch (eStep) {
            $('bh-status').textContent = '[BH-1902] Error al leer ' + f.name + ': ' + (eStep && eStep.message ? eStep.message : 'error');
            done();
          }
        })(0);
      } catch (eOuter) {
        $('bh-status').textContent = '[BH-1902] No se pudo adjuntar el archivo: ' + (eOuter && eOuter.message ? eOuter.message : 'error');
        done();
      }
    });
  }
  function addFiles(list) { Array.prototype.slice.call(list).forEach(function (f) { busy = busy.then(function () { return addFile(f); }); }); }

  $('bh-name').value = S.technician || ''; $('bh-role').value = S.role || ''; $('bh-verdict').value = S.verdict || '';
  $('bh-name').oninput = function () { S.technician = this.value; mark(true); };
  $('bh-role').oninput = function () { S.role = this.value; mark(true); };
  $('bh-verdict').oninput = function () { S.verdict = this.value; mark(true); };
  function addNote() {
    var v = $('bh-note').value.trim(); if (!v) { return; }
    S.notes.push({ time: new Date().toISOString().replace(/\.\d+Z/, 'Z'), text: v }); $('bh-note').value = ''; mark(true); drawNotes();
  }
  $('bh-add-note').onclick = addNote;
  $('bh-files').onchange = function () { addFiles(this.files); this.value = ''; };
  var drop = $('bh-drop');
  drop.ondragover = function (e) { e.preventDefault(); drop.classList.add('over'); };
  drop.ondragleave = function () { drop.classList.remove('over'); };
  drop.ondrop = function (e) { e.preventDefault(); drop.classList.remove('over'); addFiles(e.dataTransfer.files); };
  $('bh-print').onclick = function () { window.print(); };
  $('bh-save').onclick = function () {
    addNote();
    busy.then(function () {
      var json = JSON.stringify(S).replace(/[^\x20-\x7e]|[<>&]/g, function (ch) { return '\\u' + ('000' + ch.charCodeAt(0).toString(16)).slice(-4); });
      var doc = document.documentElement.cloneNode(true);
      doc.querySelector('#bh-tech-data').textContent = json;
      ['#bh-notes', '#bh-annexes', '#bh-status', '#bh-dirty'].forEach(function (q) { doc.querySelector(q).textContent = ''; });
      saveBlob(new Blob(['<!DOCTYPE html>\n' + doc.outerHTML], { type: 'text/html;charset=utf-8' }), 'BunnyHunter_' + S.caseId + '_con_observaciones.html');
      mark(false);
    });
  };
  window.addEventListener('beforeunload', function (e) { if (dirty) { e.preventDefault(); e.returnValue = ''; } });
  drawNotes(); drawAnnexes();
})();
'@
    return ($markup + "`r`n<script type='application/json' id='bh-tech-data'>" + $json + "</script>`r`n<script>`r`n" + $js + "`r`n</script>`r`n")
}

function Get-BHTechnicianCss {
    return @'
    .tech label { display: block; margin: 12px 0; color: var(--muted); font-size: 0.9rem; }
    .tech input[type=text], .tech textarea { display: block; width: 100%; margin-top: 4px; padding: 9px 11px; font: inherit; font-size: 0.98rem; color: var(--text); background: #0f172a; border: 1px solid #64748b; border-radius: 5px; }
    .tech textarea { resize: vertical; }
    .tech-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 0 18px; }
    .tech button { font: inherit; padding: 8px 14px; margin: 6px 8px 6px 0; color: var(--text); background: #334155; border: 1px solid #64748b; border-radius: 5px; cursor: pointer; }
    .tech button:hover { background: #475569; }
    .tech button.primary { background: #0369a1; border-color: var(--accent); font-weight: 600; }
    .tech button.primary:hover { background: #075985; }
    .tech button.small { padding: 4px 10px; font-size: 0.85rem; }
    .tech :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .tech-note { border: 1px solid var(--border); background: rgba(15, 23, 42, 0.5); border-radius: 6px; padding: 12px 16px; margin: 12px 0; }
    .tech-note h3 { margin-top: 0; overflow-wrap: anywhere; }
    .tech-meta { color: var(--muted); font-size: 0.85rem; }
    .tech-text { white-space: pre-wrap; overflow-wrap: anywhere; margin: 6px 0; }
    .tech-hash { display: inline-block; max-width: 100%; overflow-wrap: anywhere; font-size: 0.82rem; margin-top: 6px; }
    .tech label.tech-drop { border: 2px dashed #64748b; border-radius: 6px; padding: 20px; text-align: center; color: var(--text); cursor: pointer; }
    .tech label.tech-drop.over { border-color: var(--accent); background: rgba(56, 189, 248, 0.12); }
    .tech-drop input { display: block; margin: 10px auto 0; max-width: 100%; color: var(--muted); }
    .tech-img { display: block; max-width: 100%; height: auto; margin: 10px 0; border: 1px solid var(--border); }
    .tech-pre { max-height: 420px; overflow: auto; background: #0f172a; padding: 12px; border-radius: 4px; font: 0.82rem Consolas, monospace; white-space: pre; }
    a { color: var(--accent); }
    @media print {
        body { background: #fff; color: #000; padding: 0; }
        section, .cover, .meta-card, .tech-note, .tech input, .tech textarea, th, code, .tech-pre { background: #fff !important; color: #000 !important; border-color: #999 !important; }
        .meta-card .value, section h2, section h3, .cover h1, .alert-info, .alert-warn, .alert-danger { color: #000 !important; }
        .tech button, .tech-drop, #bh-note, label[for=bh-note] { display: none !important; }
        .tech-pre { max-height: none; white-space: pre-wrap; }
    }
'@
}
