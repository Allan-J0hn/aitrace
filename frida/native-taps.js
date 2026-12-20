/**
 * Plaintext tap on SSL_write / SSL_write_ex in libssl (Conscrypt, so all Java HTTPS): what the app
 * actually sends, decrypted. client_port matches mitmproxy's for the same connection.
 */
(() => {
    const MAX_BYTES = 1024 * 1024;
    const tapped = new Set();
    const insideWriteEx = new Set();          // SSL_write_ex may call SSL_write: count it once

    function tapLibrary(mod) {
        if (tapped.has(mod.path)) return;
        const exp = (name) => mod.findExportByName(name);
        const write = exp('SSL_write');
        const writeEx = exp('SSL_write_ex');
        if (!write && !writeEx) return;
        tapped.add(mod.path);

        const getFd = exp('SSL_get_fd') ? new NativeFunction(exp('SSL_get_fd'), 'int', ['pointer']) : null;
        const getName = exp('SSL_get_servername')
            ? new NativeFunction(exp('SSL_get_servername'), 'pointer', ['pointer', 'int']) : null;

        function emit(ssl, buf, length) {
            if (length <= 0) return;
            const meta = { tap: 'ssl_write', lib: mod.name, size: length };
            try {
                const name = getName ? getName(ssl, 0) : NULL;      // 0 = TLSEXT_NAMETYPE_host_name
                if (!name.isNull()) meta.sni = name.readUtf8String();
            } catch (e) { /* no SNI */ }
            try {
                const fd = getFd ? getFd(ssl) : -1;
                if (fd >= 0) {
                    const peer = Socket.peerAddress(fd);
                    const local = Socket.localAddress(fd);
                    if (peer && peer.ip) meta.server = `${peer.ip}:${peer.port}`;
                    if (local && local.port) meta.client_port = local.port;
                }
            } catch (e) { /* not a socket */ }
            if (length > MAX_BYTES) {
                meta.truncated = true;
                length = MAX_BYTES;
            }
            send(meta, buf.readByteArray(length));
        }

        if (write) {
            Interceptor.attach(write, {
                onEnter(args) {
                    if (!insideWriteEx.has(this.threadId)) emit(args[0], args[1], args[2].toInt32());
                }
            });
        }
        if (writeEx) {
            Interceptor.attach(writeEx, {
                onEnter(args) {
                    insideWriteEx.add(this.threadId);
                    emit(args[0], args[1], args[2].toUInt32());
                },
                onLeave() {
                    insideWriteEx.delete(this.threadId);
                }
            });
        }
        const hooked = [write && 'SSL_write', writeEx && 'SSL_write_ex'].filter(Boolean);
        console.log(`== Plaintext tap on ${mod.name} (${hooked.join(', ')}) ==`);
    }

    const isLibssl = (mod) => /^libssl\.so/.test(mod.name);
    Process.enumerateModules().filter(isLibssl).forEach(tapLibrary);
    Process.attachModuleObserver({ onAdded(mod) { if (isLibssl(mod)) tapLibrary(mod); } });
})();
