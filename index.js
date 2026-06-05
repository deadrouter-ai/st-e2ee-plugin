// --- DeadRouter E2EE Extension ---
// Attaches to the native Custom API provider.
// Encrypts outgoing requests in the browser and proxies them through ST NodeJS backend.

// --- Crypto Constants & Helpers ---
const KX_ALGO = { name: "X25519" };
const AES_GCM = { name: "AES-GCM", length: 256 };
const HKDF = { name: "HKDF" };

function base64ToBytes(base64) {
    const binString = atob(base64);
    return Uint8Array.from(binString, (m) => m.codePointAt(0));
}

function bytesToBase64(bytes) {
    const binString = Array.from(bytes, (byte) => String.fromCodePoint(byte)).join("");
    return btoa(binString);
}

const enc = new TextEncoder();
const dec = new TextDecoder();

// --- Crypto Functions ---
async function generateClientKeypair() {
    return await window.crypto.subtle.generateKey(KX_ALGO, true, ["deriveBits"]);
}

async function deriveSharedSecret(privateKey, serverPublicKeyBase64) {
    const serverPubBytes = base64ToBytes(serverPublicKeyBase64);
    const serverPubKey = await window.crypto.subtle.importKey("raw", serverPubBytes, KX_ALGO, true, []);
    const sharedSecret = await window.crypto.subtle.deriveBits({ name: "X25519", public: serverPubKey }, privateKey, 256);
    return await window.crypto.subtle.importKey("raw", sharedSecret, HKDF, false, ["deriveKey", "deriveBits"]);
}

async function encryptMessage(content, key, clientPubBytes, model, role, togglesString) {
    const nonce = window.crypto.getRandomValues(new Uint8Array(12));
    const aad = new Uint8Array([
        ...clientPubBytes,
        ...enc.encode(model),
        ...enc.encode(role),
        ...enc.encode(togglesString)
    ]);
    const ciphertext = await window.crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad },
        key,
        enc.encode(content)
    );
    const combined = new Uint8Array(nonce.length + ciphertext.byteLength);
    combined.set(nonce, 0);
    combined.set(new Uint8Array(ciphertext), nonce.length);
    return bytesToBase64(combined);
}

async function deriveHkdfBits(hkdfKeyMat, infoStr) {
    return await window.crypto.subtle.deriveBits(
        { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: enc.encode(infoStr) },
        hkdfKeyMat,
        256
    );
}

async function decryptStreamChunk(encryptedB64, keyBits, clientPubBytes, model) {
    const combined = base64ToBytes(encryptedB64);
    const nonce = combined.slice(0, 12);
    const ciphertext = combined.slice(12);

    const aad = new Uint8Array([
        ...clientPubBytes,
        ...enc.encode(model),
        ...enc.encode("stream_response")
    ]);

    const aesKey = await window.crypto.subtle.importKey("raw", keyBits, AES_GCM, false, ["decrypt"]);
    const plaintext = await window.crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad },
        aesKey,
        ciphertext
    );
    return dec.decode(plaintext);
}

// --- Local Settings & State ---
let e2eeEnabled = localStorage.getItem('deadrouter_e2ee_enable') !== "false";
let e2eeZdr = localStorage.getItem('deadrouter_zdr_enable') !== "false";
let e2eeZds = localStorage.getItem('deadrouter_zds_enable') !== "false";
let e2eeTee = localStorage.getItem('deadrouter_tee_enable') !== "false";

function isOurs(reqBody = null) {
    let source, customUrl;

    if (reqBody) {
        source = reqBody.chat_completion_source;
        customUrl = reqBody.custom_url || "";
    } else {
        const mainApi = document.getElementById('main_api')?.value;
        if (mainApi !== 'openai') return false;

        source = document.getElementById('chat_completion_source')?.value;
        customUrl = document.getElementById('custom_api_url_text')?.value || "";
    }

    if (source !== 'custom') return false;

    return customUrl.includes('127.0.0.1:5001') ||
        customUrl.includes('127.0.0.1:5443') ||
        customUrl.includes('deadrouter.com') ||
        customUrl.includes('.onion');
}

// --- Fetch Interceptor ---
const originalFetch = window.fetch;

window.fetch = async function (resource, options) {
    const isSTGenerateCall = (typeof resource === 'string' && resource.includes('/api/backends/chat-completions/generate'));

    if (isSTGenerateCall && options && options.method === 'POST') {
        try {
            const reqBody = JSON.parse(options.body);
            if (!isOurs(reqBody)) {
                return originalFetch(resource, options);
            }

            console.log("[DeadRouter] Intercepting generate call to encrypt via browser...");
            const model = reqBody.model || "gpt-oss-120b";

            if (e2eeEnabled) {
                // We will add dynamic headers and body after retrieving the ticket
                let baseHeaders = "X-E2EE-Enabled: true\nX-KX-Algo: X25519";
                let currentHeaders = reqBody.custom_include_headers || "";
                if (!currentHeaders.includes("X-E2EE-Enabled")) {
                    reqBody.custom_include_headers = currentHeaders ? currentHeaders + "\n" + baseHeaders : baseHeaders;
                }

                // Fetch a fresh ephemeral ticket via the NodeJS proxy
                const statusReq = {
                    chat_completion_source: 'custom',
                    custom_url: reqBody.custom_url,
                    custom_include_headers: reqBody.custom_include_headers,
                    custom_include_body: reqBody.custom_include_body
                };

                console.log("[DeadRouter-E2EE] Requesting ephemeral ticket via ST NodeJS proxy...");
                const statusResp = await originalFetch('/api/backends/chat-completions/status', {
                    method: 'POST',
                    headers: options.headers, // Steal CSRF token and content-type
                    body: JSON.stringify(statusReq)
                });

                if (!statusResp.ok) throw new Error("Status check failed, could not retrieve ephemeral ticket.");
                const statusData = await statusResp.json();
                const ticket = statusData.e2ee_ticket;

                if (!ticket) throw new Error("No e2ee_ticket received from DeadRouter models response!");

                const clientPair = await generateClientKeypair();
                const clientPubBytes = new Uint8Array(await window.crypto.subtle.exportKey("raw", clientPair.publicKey));
                const clientPubB64 = bytesToBase64(clientPubBytes);
                const hkdfKeyMat = await deriveSharedSecret(clientPair.privateKey, ticket.public_key);

                let togglesString = "";
                togglesString += `zdr=${e2eeZdr};`;
                togglesString += `zds=${e2eeZds};`;
                togglesString += `tee=${e2eeTee};`;

                reqBody.e2ee = true;
                reqBody.e2ee_client_pub_b64 = clientPubB64;
                reqBody.e2ee_encrypted_server_key = ticket.encrypted_private_key;
                reqBody.zdr = e2eeZdr;
                reqBody.zds = e2eeZds;
                reqBody.tee = e2eeTee;

                // Inject explicit body parameters
                let addedBody = "";
                if (!(reqBody.custom_include_body || "").includes("zdr:")) addedBody += `zdr: ${e2eeZdr}\n`;
                if (!(reqBody.custom_include_body || "").includes("zds:")) addedBody += `zds: ${e2eeZds}\n`;
                if (!(reqBody.custom_include_body || "").includes("tee:")) addedBody += `tee: ${e2eeTee}\n`;
                addedBody = addedBody.trim();

                if (addedBody) {
                    reqBody.custom_include_body = reqBody.custom_include_body ? reqBody.custom_include_body + "\n" + addedBody : addedBody;
                }

                // Inject explicit headers
                let addedDynHeaders = `X-Server-Ticket: ${ticket.encrypted_private_key}\nX-Client-Pub-Key: ${clientPubB64}`;
                reqBody.custom_include_headers = reqBody.custom_include_headers ? reqBody.custom_include_headers + "\n" + addedDynHeaders : addedDynHeaders;

                let msgCounter = 0;

                for (let msg of reqBody.messages) {
                    if (msg.content && typeof msg.content === 'string') {
                        const infoStr = `message_${msgCounter}_${msg.role}`;
                        const msgKeyBits = await deriveHkdfBits(hkdfKeyMat, infoStr);
                        const msgKey = await window.crypto.subtle.importKey("raw", msgKeyBits, AES_GCM, false, ["encrypt"]);
                        msg.content = await encryptMessage(msg.content, msgKey, clientPubBytes, model, msg.role, togglesString);
                        msgCounter++;
                    }
                }

                options.body = JSON.stringify(reqBody);

                // Pass the ENCRYPTED payload to ST NodeJS backend!
                const proxyResp = await originalFetch(resource, options);

                if (!proxyResp.ok) return proxyResp;

                if (reqBody.stream) {
                    let currentKeyBits = await deriveHkdfBits(hkdfKeyMat, "stream_init");
                    let chunkCounter = 0;

                    const ratchetStreamKey = async () => {
                        chunkCounter++;
                        const hkdfMat = await window.crypto.subtle.importKey("raw", currentKeyBits, HKDF, false, ["deriveBits"]);
                        currentKeyBits = await deriveHkdfBits(hkdfMat, `stream_chunk_${chunkCounter}`);
                    };

                    let buffer = "";
                    const transformStream = new TransformStream({
                        async transform(chunk, controller) {
                            buffer += dec.decode(chunk, { stream: true });
                            const lines = buffer.split('\n');
                            buffer = lines.pop();

                            let outputStr = "";
                            for (let line of lines) {
                                if (line.startsWith("data: ") && line !== "data: [DONE]") {
                                    try {
                                        const parsed = JSON.parse(line.substring(6));
                                        const msgDelta = parsed.choices?.[0]?.delta;
                                        const msgObj = parsed.choices?.[0]?.message;

                                        // Ignore chunks that are pure padding with no text/finish reasons
                                        if (parsed.pad && !msgDelta?.content && !msgDelta?.reasoning_content && !msgObj?.content && !msgObj?.reasoning_content && !parsed.choices?.[0]?.finish_reason) {
                                            continue;
                                        }

                                        if (msgDelta?.content) {
                                            msgDelta.content = await decryptStreamChunk(msgDelta.content, currentKeyBits, clientPubBytes, model);
                                            await ratchetStreamKey();
                                        }
                                        if (msgDelta?.reasoning_content) {
                                            msgDelta.reasoning_content = await decryptStreamChunk(msgDelta.reasoning_content, currentKeyBits, clientPubBytes, model);
                                            await ratchetStreamKey();
                                        }
                                        if (msgObj?.reasoning_content) {
                                            msgObj.reasoning_content = await decryptStreamChunk(msgObj.reasoning_content, currentKeyBits, clientPubBytes, model);
                                            await ratchetStreamKey();
                                        }
                                        if (msgObj?.content) {
                                            msgObj.content = await decryptStreamChunk(msgObj.content, currentKeyBits, clientPubBytes, model);
                                            await ratchetStreamKey();
                                        }
                                        outputStr += "data: " + JSON.stringify(parsed) + "\n";
                                    } catch (e) {
                                        console.error("[DeadRouter-E2EE] Decryption error on chunk:", e);
                                        outputStr += line + "\n";
                                    }
                                } else {
                                    outputStr += line + "\n";
                                }
                            }
                            if (outputStr) controller.enqueue(enc.encode(outputStr));
                        },
                        flush(controller) {
                            if (buffer) controller.enqueue(enc.encode(buffer));
                        }
                    });

                    return new Response(proxyResp.body.pipeThrough(transformStream), {
                        headers: proxyResp.headers,
                        status: proxyResp.status,
                        statusText: proxyResp.statusText
                    });
                } else {
                    const jsonResp = await proxyResp.json();
                    let currentKeyBits = await deriveHkdfBits(hkdfKeyMat, "stream_init");
                    let chunkCounter = 0;

                    const ratchetStreamKey = async () => {
                        chunkCounter++;
                        const hkdfMat = await window.crypto.subtle.importKey("raw", currentKeyBits, HKDF, false, ["deriveBits"]);
                        currentKeyBits = await deriveHkdfBits(hkdfMat, `stream_chunk_${chunkCounter}`);
                    };

                    if (jsonResp.choices?.[0]?.message) {
                        const msgObj = jsonResp.choices[0].message;
                        if (msgObj.reasoning_content) {
                            msgObj.reasoning_content = await decryptStreamChunk(msgObj.reasoning_content, currentKeyBits, clientPubBytes, model);
                            await ratchetStreamKey();
                        }
                        if (msgObj.content) {
                            msgObj.content = await decryptStreamChunk(msgObj.content, currentKeyBits, clientPubBytes, model);
                            await ratchetStreamKey();
                        }
                    }

                    return new Response(JSON.stringify(jsonResp), {
                        headers: proxyResp.headers,
                        status: proxyResp.status,
                        statusText: proxyResp.statusText
                    });
                }
            }
        } catch (e) {
            console.error("[DeadRouter] Failed in interceptor:", e);
            throw e;
        }
    }

    return originalFetch(resource, options);
};

// --- UI Injection ---
function injectUI() {
    const customForm = document.getElementById("custom_form");
    if (customForm && !document.getElementById("deadrouter_e2ee_container")) {
        const container = document.createElement("div");
        container.id = "deadrouter_e2ee_container";
        container.style.background = "rgba(0, 0, 0, 0.2)";
        container.style.padding = "12px";
        container.style.borderRadius = "8px";
        container.style.border = "1px solid rgba(255, 255, 255, 0.05)";
        container.style.marginTop = "10px";
        container.style.marginBottom = "10px";
        container.style.display = "none";

        container.innerHTML = `
            <h4 style="color: #ff9d00; margin-top: 0; display: flex; align-items: center; gap: 6px;">
                <i class="fa-solid fa-lock"></i> DeadRouter E2EE Config
            </h4>
            <label class="checkbox_label" for="deadrouter_e2ee_enable" style="display: flex; align-items: center; gap: 8px; margin-bottom: 8px;">
                <input type="checkbox" id="deadrouter_e2ee_enable" />
                <span>Enable E2EE</span>
            </label>
            <label class="checkbox_label" for="deadrouter_zdr_enable" style="display: flex; align-items: center; gap: 8px; margin-bottom: 8px;">
                <input type="checkbox" id="deadrouter_zdr_enable" />
                <span>Force Zero Data Retention (ZDR)</span>
            </label>
            <label class="checkbox_label" for="deadrouter_zds_enable" style="display: flex; align-items: center; gap: 8px; margin-bottom: 8px;">
                <input type="checkbox" id="deadrouter_zds_enable" />
                <span>Force Zero Data Sharing (ZDS)</span>
            </label>
            <label class="checkbox_label" for="deadrouter_tee_enable" style="display: flex; align-items: center; gap: 8px; margin-bottom: 0;">
                <input type="checkbox" id="deadrouter_tee_enable" />
                <span>Force Trusted Execution Environment (TEE)</span>
            </label>
        `;

        // Inject near the top of the custom form
        const customUrlDiv = document.getElementById("custom_url_div");
        if (customUrlDiv) {
            customUrlDiv.insertAdjacentElement('afterend', container);
        } else {
            customForm.prepend(container);
        }

        document.getElementById("deadrouter_e2ee_enable").checked = e2eeEnabled;
        document.getElementById("deadrouter_zdr_enable").checked = e2eeZdr;
        document.getElementById("deadrouter_zds_enable").checked = e2eeZds;
        document.getElementById("deadrouter_tee_enable").checked = e2eeTee;

        document.getElementById("deadrouter_e2ee_enable").addEventListener("change", (e) => {
            e2eeEnabled = e.target.checked;
            localStorage.setItem('deadrouter_e2ee_enable', e2eeEnabled);
        });
        document.getElementById("deadrouter_zdr_enable").addEventListener("change", (e) => {
            e2eeZdr = e.target.checked;
            localStorage.setItem('deadrouter_zdr_enable', e2eeZdr);
        });
        document.getElementById("deadrouter_zds_enable").addEventListener("change", (e) => {
            e2eeZds = e.target.checked;
            localStorage.setItem('deadrouter_zds_enable', e2eeZds);
        });
        document.getElementById("deadrouter_tee_enable").addEventListener("change", (e) => {
            e2eeTee = e.target.checked;
            localStorage.setItem('deadrouter_tee_enable', e2eeTee);
        });
    }

    // Toggle visibility based on whether the URL matches DeadRouter
    const container = document.getElementById("deadrouter_e2ee_container");
    if (container) {
        if (isOurs()) {
            container.style.display = "block";
        } else {
            container.style.display = "none";
        }
    }
}

setInterval(injectUI, 500);
