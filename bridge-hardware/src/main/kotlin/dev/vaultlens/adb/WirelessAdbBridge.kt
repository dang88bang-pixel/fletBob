package dev.vaultlens.adb

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Date
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

data class DiscoveredAdbEndpoint(
    val serviceName: String,
    val serviceType: String,
    val host: String,
    val port: Int
)

data class ServerCertificateInfo(
    val fingerprintSha256: String,
    val subject: String,
    val issuer: String,
    val notAfter: String
)

/**
 * WLAN-ADB.
 *
 * Unterstützt:
 * 1. **Klassisches TCP-ADB** (`adb tcpip 5555`), authentifiziert über den
 *    persistenten RSA-Schlüssel – vollständig implementiert.
 * 2. **TLS-ADB** (`_adb-tls-connect._tcp`, Android 11+): Client-Zertifikat aus dem
 *    ADB-Schlüssel, Server-Zertifikat ausschließlich per gepinntem SHA-256
 *    akzeptiert (kein Trust-All). Der Fingerprint wird über
 *    [probeServerCertificate] ermittelt und muss vom Nutzer bestätigt werden.
 *
 * Bewusste Grenze: Das SPAKE2-Pairing (`adb pair`) ist nicht implementiert,
 * weil die verfügbare SPAKE2-Implementierung LGPL-3.0 ist und damit gegen die
 * Lizenzvorgabe verstößt. Das einmalige Koppeln erfolgt deshalb in den
 * Android-Entwickleroptionen (6-stelliger Code) oder mit dem offiziellen adb.
 */
class WirelessAdbBridge(
    private val context: Context,
    private val keyStore: AdbKeyStore
) {

    companion object {
        const val SERVICE_TLS_CONNECT = "_adb-tls-connect._tcp."
        const val SERVICE_TLS_PAIRING = "_adb-tls-pairing._tcp."
        const val SERVICE_CLASSIC_ADB = "_adb._tcp."
    }

    private val nsdManager = context.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val listeners = mutableListOf<NsdManager.DiscoveryListener>()

    fun startDiscovery(
        serviceType: String = SERVICE_TLS_CONNECT,
        onFound: (DiscoveredAdbEndpoint) -> Unit,
        onError: (String) -> Unit
    ) {
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) = Unit
            override fun onDiscoveryStopped(serviceType: String) = Unit
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                onError("mDNS-Start fehlgeschlagen ($serviceType, Code $errorCode)")
            }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) = Unit
            override fun onServiceLost(serviceInfo: NsdServiceInfo) = Unit

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                nsdManager.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) {
                        onError("mDNS-Auflösung fehlgeschlagen (Code $errorCode)")
                    }

                    override fun onServiceResolved(info: NsdServiceInfo) {
                        val host = info.host?.hostAddress ?: return
                        onFound(
                            DiscoveredAdbEndpoint(
                                serviceName = info.serviceName,
                                serviceType = info.serviceType,
                                host = host,
                                port = info.port
                            )
                        )
                    }
                })
            }
        }
        synchronized(listeners) { listeners.add(listener) }
        nsdManager.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, listener)
    }

    fun stopDiscovery() {
        synchronized(listeners) {
            listeners.forEach { runCatching { nsdManager.stopServiceDiscovery(it) } }
            listeners.clear()
        }
    }

    /** Klassisches TCP-ADB (Port 5555) – unverschlüsselt, aber schlüsselbasiert. */
    fun executeReadOnlyShellClassic(
        host: String,
        port: Int = 5555,
        command: String,
        timeoutMs: Int = 10_000
    ): String {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            socket.soTimeout = timeoutMs
            val transport = StreamAdbTransport(socket.getInputStream(), socket.getOutputStream())
            return AdbSession(transport, keyStore).executeShell(command)
        }
    }

    /**
     * Ermittelt den Server-Fingerprint für TOFU-Pinning. Diese Verbindung
     * überträgt keine Befehle und akzeptiert jedes Zertifikat – sie dient nur
     * der Anzeige, damit der Nutzer den Pin bestätigen kann.
     */
    fun probeServerCertificate(host: String, port: Int, timeoutMs: Int = 8_000): ServerCertificateInfo {
        val context = SSLContext.getInstance("TLS")
        context.init(null, arrayOf<TrustManager>(CaptureTrustManager()), SecureRandom())
        Socket().use { raw ->
            raw.connect(InetSocketAddress(host, port), timeoutMs)
            raw.soTimeout = timeoutMs
            val tls = context.socketFactory.createSocket(raw, host, port, true) as SSLSocket
            tls.enabledProtocols = arrayOf("TLSv1.3", "TLSv1.2")
            tls.startHandshake()
            val cert = tls.session.peerCertificates.firstOrNull() as? X509Certificate
                ?: throw IllegalStateException("Server lieferte kein X.509-Zertifikat.")
            return ServerCertificateInfo(
                fingerprintSha256 = sha256Hex(cert.encoded),
                subject = cert.subjectX500Principal.name,
                issuer = cert.issuerX500Principal.name,
                notAfter = cert.notAfter.toInstant().toString()
            )
        }
    }

    /**
     * TLS-ADB mit hartem Zertifikats-Pinning und Client-Zertifikat aus dem
     * ADB-Schlüssel. Ohne passenden Pin wird die Verbindung abgebrochen.
     */
    fun executeReadOnlyShellTls(
        host: String,
        port: Int,
        pinnedFingerprintSha256: String,
        command: String,
        timeoutMs: Int = 10_000
    ): String {
        require(pinnedFingerprintSha256.matches(Regex("[0-9a-f]{64}"))) {
            "Pin muss ein SHA-256-Hex-Fingerprint (64 Zeichen, klein) sein."
        }
        val sslContext = createClientContext(pinnedFingerprintSha256)
        Socket().use { raw ->
            raw.connect(InetSocketAddress(host, port), timeoutMs)
            raw.soTimeout = timeoutMs
            val tls = sslContext.socketFactory.createSocket(raw, host, port, true) as SSLSocket
            tls.enabledProtocols = arrayOf("TLSv1.3", "TLSv1.2")
            tls.startHandshake()
            val transport = StreamAdbTransport(tls.inputStream, tls.outputStream)
            return AdbSession(transport, keyStore).executeShell(command)
        }
    }

    fun createClientContext(pinnedFingerprintSha256: String): SSLContext {
        val keyPair = keyStore.getOrCreateKeyPair()
        val now = System.currentTimeMillis()
        val subject = X500Name("CN=vaultlens-adb")
        val builder = JcaX509v3CertificateBuilder(
            subject,
            BigInteger(64, SecureRandom()),
            Date(now - 86_400_000L),
            Date(now + 10L * 365L * 86_400_000L),
            subject,
            keyPair.public
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA").build(keyPair.private)
        val certificate: X509Certificate =
            JcaX509CertificateConverter().getCertificate(builder.build(signer))

        val keyStoreLocal = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setKeyEntry("adb", keyPair.private, charArrayOf(), arrayOf(certificate))
        }
        val keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(keyStoreLocal, charArrayOf())
        }

        return SSLContext.getInstance("TLS").apply {
            init(
                keyManagerFactory.keyManagers,
                arrayOf<TrustManager>(PinnedTrustManager(pinnedFingerprintSha256)),
                SecureRandom()
            )
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private class PinnedTrustManager(private val expectedFingerprint: String) : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) = Unit

        override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
            val leaf = chain.firstOrNull() ?: throw CertificateException("Keine Server-Zertifikatskette.")
            val actual = MessageDigest.getInstance("SHA-256").digest(leaf.encoded)
                .joinToString("") { "%02x".format(it) }
            if (actual != expectedFingerprint) {
                throw CertificateException(
                    "Server-Zertifikat passt nicht zum Pin (erwartet $expectedFingerprint, erhalten $actual)."
                )
            }
            leaf.checkValidity()
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    private class CaptureTrustManager : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) = Unit
        override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
}
