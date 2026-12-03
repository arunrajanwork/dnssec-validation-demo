package demo;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.DNSKEYRecord;
import org.xbill.DNS.DNSSEC;
import org.xbill.DNS.DSRecord;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.NSRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.RRset;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

class MyDigTest {
    private static final String ROOT = "192.0.2.1";
    private static final String CHILD = "192.0.2.2";
    private static final long TTL = 300;
    private static final Name ZONE = Name.fromConstantString("example.");
    private static final Name HOST = Name.fromConstantString("www.example.");
    private static final Name NS = Name.fromConstantString("ns.example.");

    @Test
    void walksReferralsAndAuthenticatesTheAnswerUsingParentSideDs() throws Exception {
        Fixture fixture = new Fixture(false);
        MyDig.CheckedLookup result = fixture.lookup();
        assertTrue(result.secure());
        assertTrue(result.answer().getRecords().stream()
                .anyMatch(r -> r instanceof ARecord a && a.getAddress().getHostAddress().equals("192.0.2.42")));
        assertTrue(fixture.queries.contains(ROOT + " example. DS"));
        assertFalse(fixture.queries.contains(CHILD + " example. DS"));
        assertTrue(fixture.queries.contains(CHILD + " www.example. A"));
    }

    @Test
    void rejectsChangedAnswerEvenWhenTransportReplySetsAd() throws Exception {
        Fixture fixture = new Fixture(true);
        assertThrows(ExecutionException.class, fixture::lookup);
        assertTrue(fixture.trace.stream().anyMatch(line -> line.contains("SERVFAIL, AD=false")));
    }

    @Test
    void retriesAnotherRootAndDoesNotUseUnrelatedGlue() throws Exception {
        List<String> queries = new ArrayList<>();
        IterativeLookup walk = new IterativeLookup((server, request, timeout) -> {
            queries.add(server);
            if (server.equals("192.0.2.9")) {
                throw new IOException("Fixture timeout");
            }
            if (server.equals(ROOT)) {
                Message response = referral(request);
                response.addRecord(address(Name.fromConstantString("unrelated.example."), 5), Section.ADDITIONAL);
                return response;
            }
            Message response = reply(request, true);
            response.addRecord(address(HOST, 42), Section.ANSWER);
            return response;
        }, List.of("192.0.2.9", ROOT), line -> {});
        Message query = Message.newQuery(Record.newRecord(HOST, Type.A, DClass.IN));
        assertEquals(1, walk.resolve(query).getSection(Section.ANSWER).size());
        assertEquals(List.of("192.0.2.9", ROOT, CHILD), queries);
    }

    @Test
    void resolvesOutOfZoneNameserverAddressWithoutUsingSuppliedGlue() throws Exception {
        Name external = Name.fromConstantString("ns.other.");
        List<String> queries = new ArrayList<>();
        IterativeLookup walk = new IterativeLookup((server, request, timeout) -> {
            Name name = request.getQuestion().getName();
            queries.add(server + " " + name);
            if (name.equals(external)) {
                Message response = reply(request, true);
                response.addRecord(address(external, 2), Section.ANSWER);
                return response;
            }
            if (server.equals(ROOT)) {
                Message response = reply(request, false);
                response.addRecord(new NSRecord(ZONE, DClass.IN, TTL, external), Section.AUTHORITY);
                response.addRecord(address(external, 9), Section.ADDITIONAL);
                return response;
            }
            Message response = reply(request, true);
            response.addRecord(address(HOST, 42), Section.ANSWER);
            return response;
        }, List.of(ROOT), line -> {});
        walk.resolve(Message.newQuery(Record.newRecord(HOST, Type.A, DClass.IN)));
        assertEquals(List.of(ROOT + " " + HOST, ROOT + " " + external, CHILD + " " + HOST), queries);
    }

    private static Message reply(Message request, boolean authoritative) {
        Message response = new Message(request.getHeader().getID());
        response.addRecord(request.getQuestion(), Section.QUESTION);
        response.getHeader().setFlag(Flags.QR);
        if (authoritative) {
            response.getHeader().setFlag(Flags.AA);
        }
        return response;
    }

    private static Message referral(Message request) {
        Message response = reply(request, false);
        response.addRecord(new NSRecord(ZONE, DClass.IN, TTL, NS), Section.AUTHORITY);
        response.addRecord(address(NS, 2), Section.ADDITIONAL);
        return response;
    }

    private static ARecord address(Name name, int lastOctet) {
        return new ARecord(name, DClass.IN, TTL, new byte[]{(byte) 192, 0, 2, (byte) lastOctet});
    }

    private record Key(DNSKEYRecord record, KeyPair pair) {
        static Key create(Name name) throws Exception {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair pair = generator.generateKeyPair();
            return new Key(new DNSKEYRecord(name, DClass.IN, TTL, 257, 3,
                    DNSSEC.Algorithm.ECDSAP256SHA256, pair.getPublic()), pair);
        }
    }

    private static final class Fixture {
        private final Key root = Key.create(Name.root);
        private final Key child = Key.create(ZONE);
        private final Instant now = Instant.now();
        private final DSRecord anchor = new DSRecord(Name.root, DClass.IN, TTL, 2, root.record());
        private final DSRecord delegation = new DSRecord(ZONE, DClass.IN, TTL, 2, child.record());
        private final List<String> queries = new ArrayList<>();
        private final List<String> trace = new ArrayList<>();
        private final boolean changed;

        Fixture(boolean changed) throws Exception {
            this.changed = changed;
        }

        MyDig.CheckedLookup lookup() throws Exception {
            IterativeLookup walk = new IterativeLookup(this::send, List.of(ROOT), trace::add);
            return MyDig.lookup(walk, new ByteArrayInputStream(
                    anchor.toString().getBytes(StandardCharsets.US_ASCII)), HOST, Type.A, trace::add);
        }

        private Message send(String server, Message request, java.time.Duration timeout) throws IOException {
            Record question = request.getQuestion();
            assertFalse(request.getHeader().getFlag(Flags.RD));
            queries.add(server + " " + question.getName() + " " + Type.string(question.getType()));
            Message response = reply(request, true);
            if (server.equals(ROOT)) {
                if (question.getName().equals(Name.root) && question.getType() == Type.DNSKEY) {
                    return addSigned(response, root.record(), root, root.record());
                }
                if (question.getName().equals(ZONE) && question.getType() == Type.DS) {
                    return addSigned(response, delegation, root, delegation);
                }
                return referral(request);
            }
            if (question.getName().equals(ZONE) && question.getType() == Type.DNSKEY) {
                return addSigned(response, child.record(), child, child.record());
            }
            assertEquals(HOST, question.getName());
            assertEquals(Type.A, question.getType());
            response.getHeader().setFlag(Flags.AD);
            return addSigned(response, address(HOST, 42), child, address(HOST, changed ? 43 : 42));
        }

        private Message addSigned(Message response, Record signed, Key signer, Record delivered) throws IOException {
            try {
                response.addRecord(delivered, Section.ANSWER);
                response.addRecord(DNSSEC.sign(new RRset(signed), signer.record(), signer.pair().getPrivate(),
                        now.minusSeconds(60), now.plusSeconds(300)), Section.ANSWER);
                return response;
            } catch (DNSSEC.DNSSECException failure) {
                throw new IOException(failure);
            }
        }
    }
}
