// findings.js - zeigt die eingeordneten Befunde.
//
// Die Seite fragt /findings (JSON). Steht dort "Erste Auswertung laeuft", fragt
// sie nach kurzer Zeit erneut - die Berechnung laeuft im Hintergrund, damit kein
// Seitenaufruf auf Platte oder Netz wartet.

let alleGruppen = [];
let prueferStand = null;
let ollamaStand = [];

function esc(text) {
    return String(text == null ? '' : text)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

// Die Stufen tragen Umlaute; die CSS-Klassen nicht. Beides an einer Stelle,
// sonst schreibt die Zeile "ungeprüft", obwohl der Grund "bestätigt" sagt.
const STUFEN = {
    'bestätigt': {klasse: 'bestaetigt', text: 'bestätigt'},
    'bedingt': {klasse: 'bedingt', text: 'bedingt'},
    'ungeprüft': {klasse: 'ungeprueft', text: 'ungeprüft'},
};

function stufeKlasse(stufe) {
    return (STUFEN[stufe] || STUFEN['ungeprüft']).klasse;
}

function stufeText(stufe) {
    return (STUFEN[stufe] || STUFEN['ungeprüft']).text;
}

function kopfZeichnen(daten) {
    const z = daten.zaehlung || {};
    const teile = [];
    teile.push(`<span class="chip">${(daten.hosts || []).length} Hosts</span>`);
    teile.push(`<span class="chip">${alleGruppen.length} Produkte</span>`);
    if (z.bestaetigt) teile.push(`<span class="chip wichtig">${z.bestaetigt} bestätigt</span>`);
    if (z.bedingt) teile.push(`<span class="chip">${z.bedingt} bedingt</span>`);
    if (z.ungeprueft) teile.push(`<span class="chip">${z.ungeprueft} ungeprüft</span>`);
    if (daten.stand) teile.push(`<span class="chip">Stand ${esc(daten.stand.replace('T', ' '))}</span>`);
    if (daten.hinweis) teile.push(`<span class="chip">${esc(daten.hinweis)}</span>`);
    document.getElementById('befund-kopf').innerHTML = teile.join('');
}

function vergleichen(cve) {
    return cve && cve.version ? `Version ${cve.version}` : '';
}

function gruppeZeichnen(gruppe) {
    const zeilen = gruppe.cves.map(cve => {
        const note = cve.score == null ? '–' : cve.score.toFixed(1);
        return `<div class="cve-zeile">
            <span class="cve-id">${esc(cve.cve)}</span>
            <span class="note">${esc(note)}</span>
            <span class="stufe ${esc(stufeKlasse(cve.stufe))}">${esc(stufeText(cve.stufe))}</span>
            <span class="grund">${esc(cve.grund)}</span>
        </div>`;
    }).join('');

    // Die Version, mit der wirklich verglichen wurde - der Dienstname nennt
    // bei eingebetteten Bibliotheken oft eine andere.
    const verglichen = gruppe.cves.find(c => c.version);
    const titel = `${esc(gruppe.produkt)}` +
        (vergleichen(verglichen) ? ` <span class="dienst">${esc(vergleichen(verglichen))}</span>` : '');

    // Ein Modell darf einen Satz begruenden - die Handlung steht schon fest.
    const ersteCve = gruppe.cves.length ? gruppe.cves[0].cve : '';
    const knopf = `<button class="explain" data-ip="${esc(gruppe.ip)}"
        data-produkt="${esc(gruppe.produkt)}" data-cve="${esc(ersteCve)}"
        style="margin-top:6px;background:#222;color:#ddd;border:1px solid #444;
        font-family:monospace;font-size:11px;padding:2px 8px;cursor:pointer;">Begründung holen</button>
        <div class="erklaerung" style="font-size:12px;color:#9fd0a8;margin-top:4px;"></div>`;

    const handlung = gruppe.handlung
        ? `<div class="handlung">→ ${esc(gruppe.handlung)}</div>`
        : '<div class="handlung leer">→ keine Handlung hinterlegt</div>';

    return `<div class="gruppe">
        <div class="gruppe-titel"><strong>${titel}</strong>
            <span class="dienst">· ${esc(gruppe.dienst)}</span></div>
        ${zeilen}
        ${handlung}
        ${knopf}
    </div>`;
}

async function updateChip() {
    // Der Stand des Geräts selbst: hinter der Veröffentlichung oder nicht.
    try {
        const antwort = await fetch('/update', {cache: 'no-store'});
        const d = await antwort.json();
        const chip = document.createElement('span');
        chip.className = 'chip' + (d.zustand === 'hinter' || d.schmutz ? ' wichtig' : '');
        chip.textContent = d.satz || 'Stand unbekannt';
        chip.title = 'Nur gemessen. Einspielen bleibt Handarbeit.';
        document.getElementById('befund-kopf').appendChild(chip);
    } catch (fehler) {
        // Kein Stand ist kein Grund, die Seite zu verweigern.
    }
}

function listeZeichnen() {
    const filter = (document.getElementById('filter').value || '').toLowerCase();
    const sichtbar = alleGruppen.filter(g => {
        if (!filter) return true;
        const text = `${g.ip} ${g.produkt} ${g.dienst} ` +
            g.cves.map(c => c.cve).join(' ');
        return text.toLowerCase().includes(filter);
    });

    if (!sichtbar.length) {
        document.getElementById('befund-liste').innerHTML =
            '<div class="leer">Keine Befunde.</div>';
        return;
    }

    // Nach Host gruppieren, Reihenfolge aus der Antwort übernehmen.
    const nachHost = new Map();
    sichtbar.forEach(g => {
        if (!nachHost.has(g.ip)) nachHost.set(g.ip, []);
        nachHost.get(g.ip).push(g);
    });

    let html = '';
    nachHost.forEach((gruppen, ip) => {
        const anzahl = gruppen.reduce((n, g) => n + g.cves.length, 0);
        html += `<div class="befund-host">
            <div class="kopf">${esc(ip)}
                <span class="dienst">${anzahl} Befund${anzahl === 1 ? '' : 'e'}</span></div>
            ${gruppen.map(gruppeZeichnen).join('')}
        </div>`;
    });
    document.getElementById('befund-liste').innerHTML = html;
    prueferZeichnen(filter);
}

// Prüfungen ohne CVE: SMB-Signierung, Web-Oberflächen, Zertifikate. Getrennt
// von den CVE-Gruppen, weil es eine andere Art Aussage ist - eine Eigenschaft
// des Dienstes, kein Eintrag in einer Datenbank.
const SEVERITY = {high: 'hoch', notice: 'Hinweis', ok: 'ohne Beanstandung'};

function prueferZeichnen(filter) {
    const behaelter = document.getElementById('checker-liste');
    if (!behaelter) return;
    const alle = [...((prueferStand || {}).befunde || []), ...(ollamaStand || [])];
    const zeilen = alle.filter(b => {
        if (!filter) return true;
        return `${b.ip} ${b.target} ${b.check} ${b.text}`.toLowerCase().includes(filter);
    });

    if (!prueferStand && !(ollamaStand || []).length) {
        behaelter.innerHTML = '<div class="leer">Noch kein Prüfer-Lauf.</div>';
        return;
    }
    if (!zeilen.length) {
        behaelter.innerHTML = '<div class="leer">Keine Prüfungen dazu.</div>';
        return;
    }

    const kopf = prueferStand
        ? `Stand ${esc((prueferStand.stand || '').replace('T', ' '))} —
        ${(prueferStand.hosts_geprueft || 0)} Hosts geprüft`
        : 'Ollama-Funde';
    const html = zeilen.map(b => `<div class="pruef-zeile">
            <span class="target">${esc(b.target)}</span>
            <span class="check">${esc(b.check)}</span>
            <span class="severity ${esc(b.severity)}">${esc(SEVERITY[b.severity] || b.severity)}</span>
            <span class="pruef-text">${esc(b.text)}</span>
        </div>`).join('');
    behaelter.innerHTML = `<div class="leer">${kopf}</div>${html}`;
}

async function laden() {
    try {
        const antwort = await fetch('/findings', {cache: 'no-store'});
        const daten = await antwort.json();
        alleGruppen = daten.gruppen || [];
        prueferStand = daten.checker || null;
        ollamaStand = daten.ollama || [];
        kopfZeichnen(daten);
        listeZeichnen();
        if (!daten.stand) {
            // Erste Auswertung laeuft noch.
            setTimeout(laden, 4000);
        }
    } catch (fehler) {
        document.getElementById('befund-liste').innerHTML =
            `<div class="leer">Befunde nicht abrufbar: ${esc(fehler)}</div>`;
    }
}

async function abgleichen() {
    const knopf = document.getElementById('abgleich');
    const status = document.getElementById('abgleich-status');
    knopf.disabled = true;
    status.textContent = 'Abgleich läuft (eine NVD-Anfrage je Produkt)…';
    try {
        await fetch('/findings/refresh', {cache: 'no-store'});
    } catch (fehler) {
        status.textContent = `Abgleich nicht gestartet: ${fehler}`;
        knopf.disabled = false;
        return;
    }
    // Warten, bis die Auswertung einen neuen Stand traegt.
    const alt = (document.getElementById('befund-kopf').textContent || '');
    let versuche = 0;
    const cadence = setInterval(async () => {
        versuche += 1;
        await laden();
        const neu = (document.getElementById('befund-kopf').textContent || '');
        if (neu !== alt || versuche > 24) {
            clearInterval(cadence);
            knopf.disabled = false;
            status.textContent = neu !== alt ? 'Fertig.' : 'Noch keine Änderung.';
        }
    }, 5000);
}

async function begruenden(ereignis) {
    const knopf = ereignis.target.closest('button.explain');
    if (!knopf) return;
    const feld = knopf.parentElement.querySelector('.erklaerung');
    knopf.disabled = true;
    feld.textContent = '…';
    const frage = new URLSearchParams({
        ip: knopf.dataset.ip,
        produkt: knopf.dataset.produkt,
        cve: knopf.dataset.cve,
    });
    try {
        const antwort = await fetch('/erklaerung?' + frage.toString(), {cache: 'no-store'});
        const daten = await antwort.json();
        if (daten.text) {
            feld.textContent = daten.text;
        } else {
            feld.textContent = 'Keine Begründung: ' + (daten.grund || 'unbekannter Grund');
            feld.style.color = '#999';
        }
    } catch (fehler) {
        feld.textContent = 'Nicht abrufbar: ' + fehler;
    }
    knopf.disabled = false;
}

document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('filter').addEventListener('input', listeZeichnen);
    document.getElementById('befund-liste').addEventListener('click', begruenden);
    laden();
    updateChip();
});
