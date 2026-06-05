# DeadRouter E2EE (SillyTavern Extension)

The **DeadRouter E2EE** extension provides absolute zero-trust privacy for AI roleplay and text generation. It is specifically designed to work **only** with the [DeadRouter](https://deadrouter.com) backend infrastructure (including its local gateways and `.onion` Tor services).

By hooking directly into SillyTavern's network layer, this extension seamlessly encrypts your prompts before they ever leave your browser and decrypts the AI's responses completely client-side. The intermediate proxy servers and ISP nodes can only see impenetrable ciphertext.

## Core Features

- **Absolute-Hell E2EE**: Intercepts native fetch calls to the `Custom` OpenAI-compatible API and encrypts messages using AES-256-GCM.
- **X25519 Key Exchange**: Ephemeral Diffie-Hellman key exchange ensures perfect forward secrecy for every single generation request.
- **Streaming HKDF Ratcheting**: Generates a new cryptographic key for *every single token chunk* streamed from the backend.
- **Side-Channel Protection**: Automatically drops and cleans up dummy padding chunks sent by the server to prevent packet-size and timing analysis.
- **Zero Data Retention (ZDR)**: Forces upstream providers to immediately purge your queries from memory.
- **Zero Data Sharing (ZDS)**: Explicitly opts out of any data sharing or model training pipelines.
- **Hardware Attestation (TEE)**: Forces the proxy to mathematically prove the upstream model is running inside a secure Trusted Execution Environment (like Intel TDX or NVIDIA H100 Confidential Compute) before sending the payload.

## Installation & Usage

1. **Install the Extension**: Ensure this folder is placed inside your SillyTavern extensions folder: `public/scripts/extensions/deadrouter-e2ee/`.
2. **Select the Provider**: In the SillyTavern API Connections tab, select the **Custom** (OpenAI-compatible) API provider.
3. **Configure the URL**: Enter your DeadRouter gateway URL. The extension will automatically activate when it detects one of the following domains:
   - `deadrouter.com`
   - `.onion` (Tor hidden services)
   - `127.0.0.1:5001` or `127.0.0.1:5443` (Local gateways)
4. **Configure Privacy Settings**: Once a valid URL is entered, a custom **"DeadRouter E2EE Config"** panel will appear directly below the URL box. You can toggle the following capabilities:
   - *Enable E2EE*
   - *Force Zero Data Retention (ZDR)*
   - *Force Zero Data Sharing (ZDS)*
   - *Force Trusted Execution Environment (TEE)*

## How It Works

1. When you hit "Generate", the extension intercepts the outbound network request.
2. It pauses the generation to request an ephemeral cryptographic ticket (`e2ee_ticket`) from the DeadRouter backend.
3. It derives an X25519 shared secret entirely inside your browser using the `window.crypto.subtle` Web Crypto API.
4. Your system prompt, chat history, and generation parameters are fully encrypted.
5. The request is passed to SillyTavern's NodeJS proxy, which routes it over Tor/clearnet to the DeadRouter server.
6. The DeadRouter validates hardware attestation, proxies the payload to the confidential enclave, streams the encrypted response back, and the extension decrypts the stream inline.

## Requirements

- This extension ONLY works with DeadRouter backend servers. It will safely ignore any requests made to standard OpenAI, Anthropic, or local LLM instances.
- Requires a modern browser with Web Crypto API support (HTTPS or `localhost`).
