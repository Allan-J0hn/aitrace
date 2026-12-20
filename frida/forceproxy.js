// Ignore OkHttp's .proxy(NO_PROXY) so it keeps using the system proxy (capture.sh --proxy only).

Java.perform(function () {
    const Proxy = Java.use("java.net.Proxy");
    try {
        const Builder = Java.use("okhttp3.OkHttpClient$Builder");
        const proxy = Builder.proxy.overload("java.net.Proxy");
        proxy.implementation = function (p) {
            if (p && p.equals(Proxy.NO_PROXY.value)) return this;
            return proxy.call(this, p);
        };
        console.log("[+] OkHttp Builder.proxy(NO_PROXY) hook installed");
    } catch (e) {
        // no OkHttp in this app
    }
});
