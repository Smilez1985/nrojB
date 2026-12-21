
// Mindestabstand zwischen zwei Bildern: Regler, Vorgaben und freie Eingabe
// (Tage/Stunden/Minuten) schreiben alle in dasselbe Feld in Minuten.
const REDRAW_KEY = "min_redraw_minutes";
const REDRAW_PRESETS = [
    [5, "5 min"], [15, "15 min"], [60, "1 h"],
    [180, "3 h"], [300, "5 h"], [720, "12 h"], [1440, "24 h"]
];

function redrawClamp(minutes) {
    const n = Number(minutes);
    if (!isFinite(n)) return 10;
    return Math.max(1, Math.min(1440, Math.round(n)));
}

function redrawParts(minutes) {
    const total = redrawClamp(minutes);
    return {
        d: Math.floor(total / 1440),
        h: Math.floor((total % 1440) / 60),
        m: total % 60
    };
}

function redrawLabel(minutes) {
    const p = redrawParts(minutes);
    const bits = [];
    if (p.d) bits.push(p.d + " T");
    if (p.h) bits.push(p.h + " h");
    if (p.m || bits.length === 0) bits.push(p.m + " min");
    return bits.join(" ");
}

function redrawShow(minutes) {
    const total = redrawClamp(minutes);
    const p = redrawParts(total);
    const hidden = document.getElementById(REDRAW_KEY);
    if (hidden) hidden.value = total;
    const slider = document.getElementById(REDRAW_KEY + "_slider");
    if (slider && Number(slider.value) !== total) slider.value = total;
    for (const [part, suffix] of [["d", "_d"], ["h", "_h"], ["m", "_m"]]) {
        const field = document.getElementById(REDRAW_KEY + suffix);
        if (field && Number(field.value) !== p[part]) field.value = p[part];
    }
    const out = document.getElementById(REDRAW_KEY + "_out");
    if (out) out.textContent = redrawLabel(total);
}

function redrawSet(minutes) { redrawShow(minutes); }

function redrawFromParts() {
    const get = (suffix) => {
        const el = document.getElementById(REDRAW_KEY + suffix);
        return el ? Number(el.value) || 0 : 0;
    };
    redrawShow(get("_d") * 1440 + get("_h") * 60 + get("_m"));
}

function redrawFieldHtml(key, minutes) {
    const total = redrawClamp(minutes);
    const p = redrawParts(total);
    const options = REDRAW_PRESETS
        .map(([value, label]) => `<option value="${value}"${value === total ? " selected" : ""}>${label}</option>`)
        .join("");
    const pick = (suffix, value, max, label) =>
        `<input type="number" id="${key}${suffix}" min="0" max="${max}" value="${value}"
                style="width:3.5em" title="${label}" oninput="redrawFromParts()"> ${label}`;
    return `
        <div class="section-item">
            <label for="${key}_slider">${key}: <output id="${key}_out">${redrawLabel(total)}</output></label>
            <input type="hidden" id="${key}" name="${key}" value="${total}">
            <input type="range" id="${key}_slider" min="1" max="1440" step="1"
                   value="${total}" oninput="redrawSet(this.value)">
            <select onchange="redrawSet(this.value)" style="margin-left:8px">
                <option value="">Vorgabe…</option>${options}
            </select>
            <div style="margin-top:6px">${pick("_d", p.d, 1, "T")} ${pick("_h", p.h, 23, "h")} ${pick("_m", p.m, 59, "min")}</div>
        </div>
    `;
}

function generateConfigForm(config) {
    const formElement = document.querySelector(".config-form");
    formElement.innerHTML = ''; // Clear the form
    
    const leftColumn = document.createElement('div');
    leftColumn.classList.add('left-column');
    
    const rightColumn = document.createElement('div');
    rightColumn.classList.add('right-column');
    
    for (const [key, value] of Object.entries(config)) {
        if (key.startsWith("__title_")) {
            rightColumn.innerHTML += `<div class="section-title"><b>${value}</b></div>`;
        } else if (typeof value === "boolean") {
            const checked = value ? "checked" : "";
            leftColumn.innerHTML += `
    
                <div class="label-switch">
                    <label class="switch">
                        <input type="checkbox" id="${key}" name="${key}" ${checked}>
                        <span class="slider round"></span>
                    </label>
                    <label for="${key}">${key}</label>
                </div>
            `;
        } else if (Array.isArray(value)) {
            const listValue = value.join(',');
            rightColumn.innerHTML += `
                <div class="section-item">
                    <label for="${key}">${key}:</label>
                    <input type="text" id="${key}" name="${key}" value="${listValue}">
                </div>
            `;
        } else if (key === REDRAW_KEY) {
            rightColumn.innerHTML += redrawFieldHtml(key, value);
        } else if (!isNaN(value) && !key.toLowerCase().includes("ip") && !key.toLowerCase().includes("mac")) {
            rightColumn.innerHTML += `
                <div class="section-item">
                    <label for="${key}">${key}:</label>
                    <input type="number" id="${key}" name="${key}" value="${value}">
                </div>
            `;
        } else {
            rightColumn.innerHTML += `
                <div class="section-item">
                    <label for="${key}">${key}:</label>
                    <input type="text" id="${key}" name="${key}" value="${value}">
                </div>
            `;
        }
    }
    
    formElement.appendChild(leftColumn);
    formElement.appendChild(rightColumn);
    
    // Add a spacer div at the end for better scrolling experience
    formElement.innerHTML += '<div style="height: 50px;"></div>';
    }
    
    
    function saveConfig() {
        console.log("Saving configuration...");
        const formElement = document.querySelector(".config-form");
    
        if (!formElement) {
            console.error("Form element not found.");
            return;
        }
    
        const formData = new FormData(formElement);
        const formDataObj = {};
        // Each of these fields contains an array of data.  Lets track these so we can ensure the format remains an array for the underlying structure.
        const arrayFields = [
            "portlist",
            "mac_scan_blacklist",
            "ip_scan_blacklist",
            "steal_file_names",
            "steal_file_extensions",
        ];

        formData.forEach((value, key) => {
            // Check if the input from the user contains a `,` character or is a known array field
            if (value.includes(',') || arrayFields.includes(key)) {
                formDataObj[key] = value.split(',').map(item => {
                    const trimmedItem = item.trim();
                    return isNaN(trimmedItem) || trimmedItem == "" ? trimmedItem : parseFloat(trimmedItem);
                });
            } else {
                formDataObj[key] = value === 'on' ? true : (isNaN(value) ? value : parseFloat(value));
            }
        });
    
        formElement.querySelectorAll('input[type="checkbox"]').forEach((checkbox) => {
            if (!formData.has(checkbox.name)) {
                formDataObj[checkbox.name] = false;
            }
        });
    
        console.log("Form data:", formDataObj);
    
        const xhr = new XMLHttpRequest();
        xhr.open("POST", "/save_config", true);
        xhr.setRequestHeader("Content-Type", "application/json;charset=UTF-8");
        xhr.onreadystatechange = function () {
            if (xhr.readyState == 4) {
                console.log("Response status: " + xhr.status);
                if (xhr.status == 200) {
                    loadConfig();
                } else {
                    console.error("Failed to save configuration");
                    alert("Failed to save configuration");
                }
            }
        };
        xhr.send(JSON.stringify(formDataObj));
    }
    
    function restoreDefault() {
        fetch('/restore_default_config').then(response => response.json()).then(data => {
            generateConfigForm(data);
        });
    }
    
    function loadConfig() {
        fetch('/load_config').then(response => response.json()).then(data => {
            generateConfigForm(data);
        });
    }
    
    function toggleWifiPanel() {
        let wifiPanel = document.getElementById('wifi-panel');
        if (wifiPanel.style.display === 'block') {
            clearInterval(wifiIntervalId);
            wifiPanel.style.display = 'none';
        } else {
            scanWifi(true); // Pass true to start the update interval
        }
    }
    
    function closeWifiPanel() {
        clearInterval(wifiIntervalId);
        let wifiPanel = document.getElementById('wifi-panel');
        wifiPanel.style.display = 'none';
    }
    
    
    let wifiIntervalId;
    
    function scanWifi(update = false) {
        fetch('/scan_wifi')
            .then(response => response.json())
            .then(data => {
                console.log("Current SSID:", data.current_ssid); // Debugging
                let wifiPanel = document.getElementById('wifi-panel');
                let wifiList = document.getElementById('wifi-list');
                wifiList.innerHTML = '';
                data.networks.forEach(network => {
                    let li = document.createElement('li');
                    li.innerText = network;
                    li.setAttribute('data-ssid', network);
                    li.onclick = () => connectWifi(network);
                    if (network === data.current_ssid) {
                        li.classList.add('current-wifi'); // Apply the class if it's the current SSID
                        li.innerText += " ✅"; // Add the checkmark icon
                    }
                    wifiList.appendChild(li);
                });
                if (data.networks.length > 0) {
                    wifiPanel.style.display = 'block';
                    if (update) {
                        clearInterval(wifiIntervalId);
                        wifiIntervalId = setInterval(() => scanWifi(true), 5000);
                    }
                }
            })
            .catch(error => {
                console.error('Error:', error);
            });
    }
    
    
    
    function connectWifi(ssid) {
        let password = prompt("Enter the password for " + ssid);
        if (password) {
            fetch('/connect_wifi', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({ ssid: ssid, password: password }),
            })
            .then(response => response.json())
            .then(data => alert(data.message))
            .catch(error => alert('Error: ' + error));
        }
    }
    
    
        
    
    function adjustFormPadding() {
        const toolbarHeight = document.querySelector('.toolbar').offsetHeight;
        const formElement = document.querySelector('.config-form');
        formElement.style.paddingBottom = toolbarHeight + 'px';
    }
    
    window.addEventListener('load', () => {
        adjustFormPadding();
    });
    window.addEventListener('resize', () => {
        adjustFormPadding();
    }); // Adjust size on window resize
    
    document.addEventListener("DOMContentLoaded", function() {
        loadConfig();
    
    });

    let fontSize = 12;

    // Adjust font size based on device type
    if (/Mobi|Android/i.test(navigator.userAgent)) {
        fontSize = 7; // size for mobile devices
    }
    
    function adjustConfigFontSize(change) {
        fontSize += change;
        
        // Retrieve all elements with the class 'section-item'
        var sectionItems = document.getElementsByClassName('section-item');
        
        // Loop through each element and apply the style
        for (var i = 0; i < sectionItems.length; i++) {
            // Apply the style to the section element
            sectionItems[i].style.fontSize = fontSize + 'px';
            
            // Retrieve all inputs inside this section element
            var inputs = sectionItems[i].getElementsByTagName('input');
            
            // Loop through each input and apply the style
            for (var j = 0; j < inputs.length; j++) {
                inputs[j].style.fontSize = fontSize + 'px';
            }
            
            // Retrieve all elements with the class 'switch' inside this section element
            var switches = sectionItems[i].getElementsByClassName('switch');
            
            // Loop through each switch and apply the style
            for (var k = 0; k < switches.length; k++) {
                switches[k].style.fontSize = fontSize + 'px';
            }
    
            // Retrieve all elements with the class 'slider round' inside this section element
            var sliders = sectionItems[i].getElementsByClassName('slider round');
            
            // Loop through each slider and apply the style
            for (var l = 0; l < sliders.length; l++) {
                sliders[l].style.width = fontSize * 2 + 'px';  // Adjust width based on fontSize
                sliders[l].style.height = fontSize + 'px';  // Adjust height based on fontSize
                sliders[l].style.borderRadius = fontSize / 2 + 'px';  // Adjust border-radius based on fontSize
            }
        }
    
        // Retrieve all elements with the class 'section-title'
        var sectionTitles = document.getElementsByClassName('section-title');
        
        // Loop through each element and apply the style
        for (var i = 0; i < sectionTitles.length; i++) {
            sectionTitles[i].style.fontSize = fontSize + 'px';
        }
    
        // Retrieve all elements with the class 'label-switch'
        var labelSwitches = document.getElementsByClassName('label-switch');
        
        // Loop through each element and apply the style
        for (var i = 0; i < labelSwitches.length; i++) {
            labelSwitches[i].style.fontSize = fontSize + 'px';
        }
        
        // Apply the style to the element with the class 'config-form'
        document.querySelector('.config-form').style.fontSize = fontSize + 'px';
    }
    

    

function toggleConfigToolbar() {
    const mainToolbar = document.querySelector('.toolbar');
    const toggleButton = document.getElementById('toggle-toolbar')
    const toggleIcon = document.getElementById('toggle-icon');
    if (mainToolbar.classList.contains('hidden')) {
        mainToolbar.classList.remove('hidden');
        toggleIcon.src = '/web/images/hide.png';
        toggleButton.setAttribute('data-open', 'false');
    } else {
        mainToolbar.classList.add('hidden');
        toggleIcon.src = '/web/images/reveal.png';
        toggleButton.setAttribute('data-open', 'true');

    }
}

// Web-Login aendern: der Endpunkt schreibt in config/local.json (eine Quelle),
// das aktuelle Passwort wird noch einmal verlangt.
async function changeLogin() {
    const status = document.getElementById('login-status');
    const current = document.getElementById('login-current').value;
    const neu = document.getElementById('login-new').value;
    const confirm = document.getElementById('login-confirm').value;
    status.textContent = '...';
    status.style.color = '#ddd';
    try {
        const antwort = await fetch('/config/password', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({current: current, new: neu, confirm: confirm})
        });
        const daten = await antwort.json();
        status.textContent = daten.message || (antwort.ok ? 'ok' : 'error');
        status.style.color = antwort.ok ? '#9be0ae' : '#e08a8a';
        if (antwort.ok) {
            document.getElementById('login-current').value = '';
            document.getElementById('login-new').value = '';
            document.getElementById('login-confirm').value = '';
        }
    } catch (fehler) {
        status.textContent = 'not reachable: ' + fehler;
        status.style.color = '#e08a8a';
    }
}
