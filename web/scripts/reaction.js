// reaction.js - Vorschläge ansehen und entscheiden.
//
// Die Seite entscheidet nichts selbst: sie schickt die Entscheidung des
// Menschen an /reaction/entscheiden. Ausgeführt wird dort nichts (Design 10b) -
// die Antwort der Gegenseite sagt das ausdrücklich.

const FELDER = [
    ['was', 'WAS'], ['warum', 'WARUM'], ['wirkung', 'WIRKUNG'],
    ['rueckweg', 'RÜCKWEG'], ['risiko', 'RISIKO'],
];

function esc(text) {
    return String(text == null ? '' : text)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

function kopfZeichnen(daten) {
    const offen = (daten.vorschlaege || []).filter(v => v.zustand === 'vorgeschlagen');
    const freigegeben = (daten.entscheidungen || []).filter(e => e.entscheidung === 'freigegeben');
    const teile = [`<span class="chip">${offen.length} offen</span>`];
    if (freigegeben.length) teile.push(`<span class="chip">${freigegeben.length} freigegeben</span>`);
    if (daten.stand) teile.push(`<span class="chip">Stand ${esc(daten.stand.replace('T', ' '))}</span>`);
    document.getElementById('kopf').innerHTML = teile.join('');
}

function vorschlagZeichnen(v) {
    const felder = FELDER.map(([schluessel, name]) => v[schluessel]
        ? `<div class="feld ${schluessel}"><span class="name">${name}</span>
             <span class="wert">${esc(v[schluessel])}</span></div>`
        : '').join('');
    const zustand = v.zustand && v.zustand !== 'vorgeschlagen'
        ? `<span class="zustand ${esc(v.zustand)}">${esc(v.zustand)}</span>` : '';
    const aktionen = v.zustand === 'vorgeschlagen' ? `
        <div class="aktionen" data-id="${esc(v.id)}">
            <button class="frei" onclick="entscheiden(this,'freigegeben')">Freigeben</button>
            <button class="ab" onclick="entscheiden(this,'abgelehnt')">Ablehnen</button>
            <button onclick="entscheiden(this,'rueckfrage')">Rückfrage</button>
            <input type="text" placeholder="Änderungswunsch oder Grund (optional)">
        </div>` : '';
    return `<div class="vorschlag">
        <div class="titel">${esc(v.ziel)} <span class="zustand">${esc(v.problem)}</span> ${zustand}</div>
        ${felder}
        ${aktionen}
    </div>`;
}

function zeichnen(daten) {
    kopfZeichnen(daten);
    const liste = daten.vorschlaege || [];
    document.getElementById('liste').innerHTML = liste.length
        ? liste.map(vorschlagZeichnen).join('')
        : '<div class="leer">Keine Vorschläge. Ein Vorschlag entsteht nur aus einem Befund der Stufe „hoch".</div>';
}

async function entscheiden(knopf, entscheidung) {
    const zeile = knopf.closest('.aktionen');
    const id = zeile.dataset.id;
    const grund = (zeile.querySelector('input').value || '').trim();
    zeile.querySelectorAll('button').forEach(k => { k.disabled = true; });
    try {
        const antwort = await fetch('/reaction/entscheiden', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({id, entscheidung, grund}),
        });
        const daten = await antwort.json();
        if (daten.status === 'success') {
            laden();
        } else {
            alert('Nicht festgehalten: ' + (daten.message || antwort.status));
            zeile.querySelectorAll('button').forEach(k => { k.disabled = false; });
        }
    } catch (fehler) {
        alert('Nicht erreichbar: ' + fehler);
        zeile.querySelectorAll('button').forEach(k => { k.disabled = false; });
    }
}

async function laden() {
    try {
        const antwort = await fetch('/reaction', {cache: 'no-store'});
        zeichnen(await antwort.json());
    } catch (fehler) {
        document.getElementById('liste').innerHTML =
            `<div class="leer">Nicht abrufbar: ${esc(fehler)}</div>`;
    }
}

document.addEventListener('DOMContentLoaded', laden);
