// Verlauf: zeigt, was Bjorn ueber die Zeit gesehen hat.
// Datenquelle ist /history (JSON), gefuellt aus data/state/bjorn.db.

let verlaufDaten = null;

function esc(text) {
    return String(text == null ? "" : text)
        .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function chip(text, extra) {
    return `<span class="verlauf-chip ${extra || ""}">${esc(text)}</span>`;
}

function renderKopf(daten) {
    const kopf = document.getElementById("verlauf-kopf");
    const s = daten.summary || {};
    const lauf = daten.run;
    const teile = [];
    if (lauf) {
        teile.push(chip(`Lauf ${lauf.id}`));
        teile.push(chip(`Stand ${(lauf.started || "").replace("T", " ")}`));
    }
    teile.push(chip(`${s.hosts || 0} Hosts`));
    teile.push(chip(`${s.ports || 0} offene Ports`));
    teile.push(chip(`${s.vulns || 0} Schwachstellen`));
    teile.push(chip(`${s.creds || 0} Zugangsdaten`));
    teile.push(chip(`${s.zombies || 0} Zombies`));
    if (s.gone) teile.push(chip(`${s.gone} nicht mehr gesehen`, "leer"));
    if (!daten.previous_run) {
        teile.push(chip("erster Lauf — alles ist neu", "leer"));
    }
    kopf.innerHTML = teile.join("");
}

function renderHost(h) {
    const ports = (h.ports || []).map(p => {
        if ((h.new_ports || []).includes(p)) return `<span class="port neu">${esc(p)}</span>`;
        return `<span class="port">${esc(p)}</span>`;
    }).join("");
    const weg = (h.gone_ports || []).map(p => `<span class="port weg">${esc(p)}</span>`).join("");
    const cves = (h.vulns || []).map(v =>
        `<span class="cve ${v.score >= 7 ? "hoch" : ""}">${esc(v.cve)}${v.score ? " (" + v.score + ")" : ""}</span>`
    ).join("");
    const creds = (h.creds || []).map(c => `<span class="port">${esc(c.service)}: ${esc(c.user)}</span>`).join("");

    const zeilen = [];
    zeilen.push(`<div class="verlauf-zeile"><span class="verlauf-ip">${esc(h.ip)}</span>` +
                `<span class="verlauf-name">${esc(h.hostname || "")}</span>` +
                (h.alive === false ? ` <span class="port weg">nicht mehr gesehen</span>` : ``) + `</div>`);
    zeilen.push(`<div class="verlauf-zeile">zuletzt gesehen: ${esc((h.last_seen || "").replace("T", " "))}` +
                ` · zuerst: ${esc((h.first_seen || "").replace("T", " "))}` +
                (h.zombie ? ` · <strong>Zombie</strong>` : ``) + `</div>`);
    zeilen.push(`<div class="verlauf-zeile">Ports: ${ports || '<span class="leer">keine offen</span>'}` +
                (weg ? ` &nbsp;weg: ${weg}` : ``) + `</div>`);
    if (cves) zeilen.push(`<div class="verlauf-zeile">CVEs: ${cves}</div>`);
    if (creds) zeilen.push(`<div class="verlauf-zeile">Zugang: ${creds}</div>`);
    return `<div class="verlauf-host">${zeilen.join("")}</div>`;
}

function renderListe() {
    if (!verlaufDaten) return;
    const filter = (document.getElementById("filter").value || "").toLowerCase();
    const liste = (verlaufDaten.hosts || []).filter(h => {
        if (!filter) return true;
        const heu = `${h.ip} ${h.hostname || ""} ${(h.ports || []).join(" ")}`.toLowerCase();
        return heu.includes(filter);
    });
    document.getElementById("verlauf-liste").innerHTML =
        liste.length ? liste.map(renderHost).join("") : '<div class="leer">Kein Host passt zum Filter.</div>';
}

function ladeVerlauf() {
    fetch("/history")
        .then(r => r.json())
        .then(daten => {
            verlaufDaten = daten;
            renderKopf(daten);
            renderListe();
        })
        .catch(err => {
            document.getElementById("verlauf-liste").innerHTML =
                `<div class="leer">Verlauf nicht abrufbar: ${esc(err)}</div>`;
        });
}

document.addEventListener("DOMContentLoaded", function () {
    document.getElementById("filter").addEventListener("input", renderListe);
    ladeVerlauf();
    setInterval(ladeVerlauf, 60000);
});
