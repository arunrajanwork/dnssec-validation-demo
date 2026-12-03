package demo;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Arrays;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.DNSKEYRecord;
import org.xbill.DNS.DNSSEC;
import org.xbill.DNS.DSRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.RRset;
import org.xbill.DNS.RRSIGRecord;

public final class DnssecDemo {
    private static final long TTL = 300;
    private static final int ALGORITHM = DNSSEC.Algorithm.ECDSAP256SHA256;
    private static final int SHA256 = DSRecord.SHA256_DIGEST_ID;

    private record SigningKey(DNSKEYRecord record, PrivateKey privateKey) {}

    public static void main(String[] args) throws Exception {
        Name parent = Name.fromString("example.");
        Name child = Name.fromString("lab.example.");
        Name host = Name.fromString("www.lab.example.");
        Instant now = Instant.now();
        SigningKey anchor = createKey(parent);
        SigningKey childSigner = createKey(child);

        // Build a fictional signed delegation and answer entirely in memory.
        DSRecord delegation = new DSRecord(child, DClass.IN, TTL, SHA256, childSigner.record());
        RRset delegationSet = new RRset(delegation);
        RRset childKeys = new RRset(childSigner.record());
        RRset answer = answer(host, 42);
        RRSIGRecord delegationSignature = sign(delegationSet, anchor, now);
        RRSIGRecord childSignature = sign(childKeys, childSigner, now);
        RRSIGRecord answerSignature = sign(answer, childSigner, now);

        DNSSEC.verify(delegationSet, delegationSignature, anchor.record(), now);
        System.out.println("Parent DS signature verified");

        DNSKEYRecord childKey = childSigner.record();
        DSRecord computed = new DSRecord(child, DClass.IN, TTL, SHA256, childKey);
        if (delegation.getFootprint() != computed.getFootprint()
                || delegation.getAlgorithm() != computed.getAlgorithm()
                || !Arrays.equals(delegation.getDigest(), computed.getDigest())) {
            throw new IllegalStateException("Child DNSKEY does not match the authenticated DS");
        }
        DNSSEC.verify(childKeys, childSignature, childKey, now);
        System.out.println("Child DNSKEY matches the authenticated DS and verifies its RRset");

        DNSSEC.verify(answer, answerSignature, childKey, now);
        System.out.println("Answer verified: www.lab.example. A 192.0.2.42");

        try {
            DNSSEC.verify(answer(host, 43), answerSignature, childKey, now);
        } catch (DNSSEC.SignatureVerificationException expected) {
            System.out.println("Changed answer rejected");
            return;
        }
        throw new IllegalStateException("Changed answer unexpectedly verified");
    }

    private static SigningKey createKey(Name owner) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = generator.generateKeyPair();
        DNSKEYRecord key = new DNSKEYRecord(owner, DClass.IN, TTL,
                DNSKEYRecord.Flags.ZONE_KEY | DNSKEYRecord.Flags.SEP_KEY,
                DNSKEYRecord.Protocol.DNSSEC, ALGORITHM, pair.getPublic());
        return new SigningKey(key, pair.getPrivate());
    }

    private static RRSIGRecord sign(RRset set, SigningKey key, Instant now) throws DNSSEC.DNSSECException {
        return DNSSEC.sign(set, key.record(), key.privateKey(), now.minusSeconds(60), now.plusSeconds(300));
    }

    private static RRset answer(Name host, int lastOctet) {
        return new RRset(new ARecord(host, DClass.IN, TTL, new byte[]{(byte) 192, 0, 2, (byte) lastOctet}));
    }
}
