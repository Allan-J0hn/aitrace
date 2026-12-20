/**
 * Plaintext taps where requests are built (OkHttp, OkHttp WebSocket, React Native, Cipher),
 * so a payload is seen even when pinning stops it from being sent. Reports go to frida_runner.py.
 */
// Deferred: hooking and deoptimizing a large app can outlast Frida's script-load timeout.
setTimeout(() => Java.perform(() => {
    const MAX_BYTES = 1024 * 1024;
    const installed = [];

    function bytes(javaArray, offset = 0, length = javaArray.length) {
        const n = Math.min(length, MAX_BYTES);
        const out = new Uint8Array(n);
        for (let i = 0; i < n; i++) out[i] = javaArray[offset + i] & 0xff;
        return out.buffer;
    }

    // Call report(this, arguments), then the original method. A failing report never breaks the app.
    function tap(overload, label, report) {
        overload.implementation = function () {
            try {
                report(this, arguments);
            } catch (e) {
                console.log(`[java-taps] ${label}: ${e.message || e}`);
            }
            return overload.apply(this, arguments);
        };
    }

    function install(name, hooks) {
        try {
            hooks();
            installed.push(name);
        } catch (e) {
            const message = `${e.message || e}`.split('\n')[0];
            const missing = /ClassNotFoundException|not found/.test(message);
            if (!missing) console.log(`[java-taps] ${name}: ${message}`);
        }
    }

    // OkHttp: method, URL and body as the app built them.
    install('OkHttp', () => {
        const name = ['okhttp3.internal.connection.RealCall', 'okhttp3.RealCall']
            .find((n) => { try { Java.use(n); return true; } catch (e) { return false; } });
        if (!name) throw new Error('OkHttp not found');
        const RealCall = Java.use(name);
        const Buffer = Java.use('okio.Buffer');
        const report = (how) => (call) => {
            const request = call.request();
            const meta = { tap: 'okhttp', call: how, method: `${request.method()}`, url: `${request.url()}` };
            const body = request.body();
            if (body === null) return send(meta);
            if (typeof body.isOneShot === 'function' && body.isOneShot()) {
                meta.note = 'one-shot body, not read';
                return send(meta);
            }
            if (typeof body.isDuplex === 'function' && body.isDuplex()) {
                meta.note = 'duplex body, not read';
                return send(meta);
            }
            const buffer = Buffer.$new();
            body.writeTo(buffer);
            const data = buffer.readByteArray();
            meta.size = data.length;
            send(meta, bytes(data));
        };
        tap(RealCall.execute.overloads[0], 'okhttp', report('execute'));
        tap(RealCall.enqueue.overloads[0], 'okhttp', report('enqueue'));
    });

    install('OkHttp WebSocket', () => {
        const RealWebSocket = Java.use('okhttp3.internal.ws.RealWebSocket');
        // Only the public overloads: both call a private send(ByteString, int).
        for (const overload of RealWebSocket.send.overloads.filter((o) => o.argumentTypes.length === 1)) {
            const isText = overload.argumentTypes[0].className === 'java.lang.String';
            tap(overload, 'websocket', (ws, [message]) => {
                if (isText) send({ tap: 'okhttp_websocket', text: `${message}` });
                else send({ tap: 'okhttp_websocket' }, bytes(message.toByteArray()));
            });
        }
    });

    // React Native: what JS code sends, before it reaches OkHttp.
    install('React Native', () => {
        const Networking = Java.use('com.facebook.react.modules.network.NetworkingModule');
        const JSONObject = Java.use('org.json.JSONObject');
        for (const overload of Networking.sendRequest.overloads) {
            tap(overload, 'react native', (module, args) => {
                const data = args[4];
                send({
                    tap: 'react_native', method: `${args[0]}`, url: `${args[1]}`,
                    text: data === null ? '' : `${JSONObject.$new(data.toHashMap())}`
                });
            });
        }
    });

    // Cipher: input in encrypt mode only. doFinal(byte[] output, int offset) takes an output buffer.
    install('Cipher', () => {
        const Cipher = Java.use('javax.crypto.Cipher');
        const System = Java.use('java.lang.System');
        const ENCRYPT_MODE = 1;
        const modes = new Map();
        for (const overload of Cipher.init.overloads) {
            tap(overload, 'cipher', (cipher, [mode]) => modes.set(System.identityHashCode(cipher), mode));
        }
        for (const method of ['update', 'doFinal']) {
            for (const overload of Cipher[method].overloads) {
                const types = overload.argumentTypes.map((t) => t.className);
                const withRange = types[1] === 'int' && types[2] === 'int';
                if (types[0] !== '[B' || (types.length > 1 && !withRange)) continue;
                tap(overload, 'cipher', (cipher, args) => {
                    const data = args[0];
                    if (data === null || modes.get(System.identityHashCode(cipher)) !== ENCRYPT_MODE) return;
                    const offset = types.length >= 3 ? args[1] : 0;
                    const length = types.length >= 3 ? args[2] : data.length;
                    if (length > 0) {
                        const algorithm = `${cipher.getAlgorithm()}`;
                        send({ tap: 'cipher', call: method, algorithm, size: length }, bytes(data, offset, length));
                    }
                });
            }
        }
    });

    // Without this, call sites ART has already compiled keep calling the original methods.
    Java.deoptimizeEverything();
    console.log(`== Java taps: ${installed.join(', ') || 'none'} ==`);
}), 0);
