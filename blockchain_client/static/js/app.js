const API_BASE = document.body.dataset.apiBase;
const encoder = new TextEncoder();

// Python uses this same sorted-key format before it checks a signature.
function canonicalize(value) {
  if (Array.isArray(value)) {
    const items = [];
    for (let index = 0; index < value.length; index += 1) {
      items.push(canonicalize(value[index]));
    }
    return "[" + items.join(",") + "]";
  }
  if (value !== null && typeof value === "object") {
    const keys = Object.keys(value).sort();
    const properties = [];
    for (let index = 0; index < keys.length; index += 1) {
      const key = keys[index];
      const property = JSON.stringify(key) + ":" + canonicalize(value[key]);
      properties.push(property);
    }
    return "{" + properties.join(",") + "}";
  }
  return JSON.stringify(value);
}

function toBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let index = 0; index < bytes.length; index += 1) {
    binary += String.fromCharCode(bytes[index]);
  }
  return btoa(binary);
}

// Send a request to the Flask API and turn server errors into readable messages.
async function api(path, options) {
  const response = await fetch(API_BASE + path, options || {});
  let result = {};
  try {
    result = await response.json();
  } catch (_) {
    result = {};
  }
  if (!response.ok) {
    throw new Error(result.error || "The ledger request failed.");
  }
  return result;
}

function showMessage(elementId, message, kind) {
  const element = document.getElementById(elementId);
  element.textContent = message || "";
  element.className = "inline-message" + (kind ? " " + kind : "");
}

function openKeyDatabase() {
  // IndexedDB keeps the mechanic's signing key in this browser.
  return new Promise(function (resolve, reject) {
    const request = indexedDB.open("vehiclechain-identities", 1);
    request.onupgradeneeded = function () {
      request.result.createObjectStore("keys");
    };
    request.onsuccess = function () {
      resolve(request.result);
    };
    request.onerror = function () {
      reject(request.error || new Error("Unable to open local key storage."));
    };
  });
}

async function saveIdentity(identity) {
  const database = await openKeyDatabase();
  return new Promise(function (resolve, reject) {
    const transaction = database.transaction("keys", "readwrite");
    transaction.objectStore("keys").put(identity, "active-mechanic");
    transaction.oncomplete = function () {
      database.close();
      resolve();
    };
    transaction.onerror = function () {
      database.close();
      reject(transaction.error || new Error("Unable to store the mechanic key."));
    };
  });
}

async function loadIdentity() {
  const database = await openKeyDatabase();
  return new Promise(function (resolve, reject) {
    const transaction = database.transaction("keys", "readonly");
    const request = transaction.objectStore("keys").get("active-mechanic");
    request.onsuccess = function () {
      database.close();
      resolve(request.result || null);
    };
    request.onerror = function () {
      database.close();
      reject(request.error || new Error("Unable to read the mechanic key."));
    };
  });
}

function appendText(parent, tag, text, className) {
  const element = document.createElement(tag);
  element.textContent = text;
  if (className) {
    element.className = className;
  }
  parent.appendChild(element);
  return element;
}

async function refreshNetworkStatus() {
  const status = document.getElementById("network-status");
  const detail = document.getElementById("network-detail");
  try {
    const result = await api("/api/status");
    status.textContent = result.chain_valid ? "Ledger online" : "Integrity check failed";
    status.className = result.chain_valid ? "is-online" : "is-error";
    detail.textContent = result.chain_length + " blocks · " + result.vehicles + " vehicles · " +
      result.authorized_mechanics + " authorized mechanics";
  } catch (error) {
    status.textContent = "Node unavailable";
    status.className = "is-error";
    detail.textContent = error.message;
  }
}

async function refreshIdentity() {
  const name = document.getElementById("identity-name");
  const fingerprint = document.getElementById("identity-fingerprint");
  try {
    const identity = await loadIdentity();
    if (!identity) {
      name.textContent = "No authorized key saved";
      fingerprint.textContent = "Authorize a key to sign service records.";
      return;
    }
    name.textContent = identity.name;
    fingerprint.textContent = "Key fingerprint · " + identity.fingerprint;
  } catch (error) {
    name.textContent = "Browser key storage unavailable";
    fingerprint.textContent = error.message;
  }
}

// Register a vehicle, then fill in its VIN in the next forms for convenience.
document.getElementById("vehicle-form").addEventListener("submit", async function (event) {
  event.preventDefault();
  const form = event.currentTarget;
  const formData = new FormData(form);
  const vehicle = {
    vin: String(formData.get("vin") || "").trim().toUpperCase(),
    make: String(formData.get("make") || "").trim(),
    model: String(formData.get("model") || "").trim(),
    year: String(formData.get("year") || "").trim() || null
  };
  try {
    const result = await api("/api/vehicles", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(vehicle)
    });
    showMessage("vehicle-message", "Vehicle registered in block " + result.block.index + ".", "success");
    document.querySelector("#service-form [name=vin]").value = vehicle.vin;
    document.querySelector("#history-form [name=vin]").value = vehicle.vin;
    form.reset();
    await refreshNetworkStatus();
  } catch (error) {
    showMessage("vehicle-message", error.message, "error");
  }
});

// Create a mechanic's key pair in the browser. Only the public key is sent to Flask.
document.getElementById("mechanic-form").addEventListener("submit", async function (event) {
  event.preventDefault();
  const formData = new FormData(event.currentTarget);
  const name = String(formData.get("name") || "").trim();
  const adminToken = String(formData.get("admin_token") || "");
  const submitButton = event.currentTarget.querySelector("button[type=submit]");
  submitButton.disabled = true;
  showMessage("mechanic-message", "Generating a local RSA key pair…", "");
  try {
    const keyPair = await crypto.subtle.generateKey(
      {
        name: "RSA-PSS",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256"
      },
      true,
      ["sign", "verify"]
    );
    const publicKeyDer = await crypto.subtle.exportKey("spki", keyPair.publicKey);
    const publicKey = toBase64(publicKeyDer);
    const result = await api("/api/mechanics/authorize", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Admin-Token": adminToken
      },
      body: JSON.stringify({name: name, public_key: publicKey})
    });
    await saveIdentity({
      name: name,
      publicKey: publicKey,
      privateKey: keyPair.privateKey,
      fingerprint: result.fingerprint
    });
    document.querySelector("#mechanic-form [name=admin_token]").value = "";
    showMessage("mechanic-message", "Authorized. This browser can now sign service records.", "success");
    await refreshIdentity();
    await refreshNetworkStatus();
  } catch (error) {
    showMessage("mechanic-message", error.message, "error");
  } finally {
    submitButton.disabled = false;
  }
});

// Sign the service details in this browser before sending them to the ledger.
document.getElementById("service-form").addEventListener("submit", async function (event) {
  event.preventDefault();
  const form = event.currentTarget;
  const formData = new FormData(form);
  const submitButton = form.querySelector("button[type=submit]");
  submitButton.disabled = true;
  try {
    const identity = await loadIdentity();
    if (!identity) {
      throw new Error("Authorize a mechanic key in this browser first.");
    }
    const payload = {
      record_id: crypto.randomUUID(),
      vin: String(formData.get("vin") || "").trim().toUpperCase(),
      service_date: String(formData.get("service_date") || ""),
      odometer_km: Number(formData.get("odometer_km")),
      description: String(formData.get("description") || "").trim(),
      mechanic_name: identity.name,
      mechanic_public_key: identity.publicKey
    };
    const signatureBytes = await crypto.subtle.sign(
      {name: "RSA-PSS", saltLength: 32},
      identity.privateKey,
      encoder.encode(canonicalize(payload))
    );
    const result = await api("/api/service-records", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({record: payload, signature: toBase64(signatureBytes)})
    });
    const message = result.odometer_rollback
      ? "Record added to block " + result.block.index + ". Odometer rollback warning: " + result.warning
      : "Signed service record added to block " + result.block.index + ".";
    showMessage("service-message", message, result.odometer_rollback ? "warning" : "success");
    document.querySelector("#history-form [name=vin]").value = payload.vin;
    await loadHistory(payload.vin);
    await refreshNetworkStatus();
  } catch (error) {
    showMessage("service-message", error.message, "error");
  } finally {
    submitButton.disabled = false;
  }
});

function renderVerification(result) {
  const box = document.createElement("div");
  box.className = "verification-box " + (result.integrity_valid ? "verified" : "failed");
  appendText(
    box,
    "strong",
    result.integrity_valid ? "History verified" : "Verification failed",
    "verification-title"
  );
  appendText(
    box,
    "span",
    result.integrity_valid
      ? "Chain, registration, signatures, and record commitments are valid."
      : "One or more chain, registration, signature, or record checks failed."
  );
  const checks = document.createElement("div");
  checks.className = "verification-checks";
  const checksToShow = [
    ["Ledger chain", result.chain_valid],
    ["VIN registration", result.vehicle_registration_on_chain],
    ["Service records", result.service_records_valid]
  ];
  for (let index = 0; index < checksToShow.length; index += 1) {
    const check = checksToShow[index];
    const label = check[0];
    const passed = check[1];
    const icon = passed ? "✓ " : "× ";
    const className = passed ? "check-ok" : "check-bad";
    appendText(checks, "span", icon + label, className);
  }
  box.appendChild(checks);
  if (result.odometer_anomalies.length) {
    appendText(
      box,
      "span",
      result.odometer_anomalies.length + " odometer rollback alert(s) are recorded for this VIN.",
      "anomaly-summary"
    );
  }
  return box;
}

async function verifyVehicle(vin, container) {
  const result = await api("/api/vehicles/" + encodeURIComponent(vin) + "/verify");
  const existing = container.querySelector(".verification-box");
  if (existing) {
    existing.remove();
  }
  container.prepend(renderVerification(result));
}

async function loadHistory(vin) {
  const container = document.getElementById("history-results");
  container.replaceChildren();
  try {
    const result = await api("/api/vehicles/" + encodeURIComponent(vin) + "/history");
    const vehicle = result.vehicle;
    const heading = document.createElement("div");
    heading.className = "history-heading";
    const vehicleName = [vehicle.year, vehicle.make, vehicle.model].filter(Boolean).join(" ");
    appendText(heading, "h3", vehicleName || "Registered vehicle");
    appendText(heading, "span", vehicle.vin, "vin-label");
    const verifyButton = document.createElement("button");
    verifyButton.className = "button button-outline";
    verifyButton.type = "button";
    verifyButton.textContent = "Verify history";
    verifyButton.addEventListener("click", async function () {
      verifyButton.disabled = true;
      try {
        await verifyVehicle(vin, container);
      } catch (error) {
        showGlobal(error.message, "error");
      } finally {
        verifyButton.disabled = false;
      }
    });
    heading.appendChild(verifyButton);
    container.appendChild(heading);

    if (!result.records.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state compact";
      appendText(empty, "strong", "No service records yet");
      appendText(empty, "span", "Authorized mechanics can add the first signed visit.");
      container.appendChild(empty);
      return;
    }

    const list = document.createElement("div");
    list.className = "record-list";
    for (let index = 0; index < result.records.length; index += 1) {
      const record = result.records[index];
      const card = document.createElement("article");
      card.className = "record-card";
      const top = document.createElement("div");
      top.className = "record-top";
      appendText(top, "strong", record.description);
      appendText(top, "span", record.service_date, "record-date");
      card.appendChild(top);
      const details = document.createElement("div");
      details.className = "record-details";
      appendText(details, "span", Number(record.odometer_km).toLocaleString() + " km");
      appendText(details, "span", "Mechanic · " + record.mechanic_name);
      card.appendChild(details);
      if (record.odometer_rollback) {
        appendText(card, "div", "Odometer rollback alert: this reading is below an earlier recorded maximum.", "record-warning");
      }
      appendText(card, "div", "Record ID · " + record.record_id, "record-id");
      list.appendChild(card);
    }
    container.appendChild(list);
    await verifyVehicle(vin, container);
  } catch (error) {
    const empty = document.createElement("div");
    empty.className = "empty-state compact error-state";
    appendText(empty, "strong", error.message);
    container.appendChild(empty);
  }
}

document.getElementById("history-form").addEventListener("submit", async function (event) {
  event.preventDefault();
  const vin = String(new FormData(event.currentTarget).get("vin") || "").trim().toUpperCase();
  await loadHistory(vin);
});

// Start the date field at today's date and keep the vehicle year limit current.
const serviceDateInput = document.querySelector("#service-form [name=service_date]");
serviceDateInput.value = new Date().toISOString().slice(0, 10);
const yearInput = document.querySelector("#vehicle-form [name=year]");
yearInput.max = String(new Date().getFullYear() + 1);

refreshNetworkStatus();
refreshIdentity();

