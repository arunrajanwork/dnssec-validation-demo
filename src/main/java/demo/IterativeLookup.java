package demo;

import java.io.IOException;
import java.net.InetAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.NSRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.Type;

/** Performs the transport walk. Authority and glue guide navigation, never grant trust. */
final class IterativeLookup {
    private static final int MAX_REFERRALS = 24;
    private static final int MAX_ADDRESS_DEPTH = 5;
    private static final int MAX_SERVERS_PER_CUT = 8;
    private static final int MAX_EXCHANGES = 150;
    private static final Duration QUERY_TIMEOUT = Duration.ofSeconds(2);
    private static final Duration LOOKUP_TIMEOUT = Duration.ofSeconds(45);

    // IPv4 bootstrap subset from https://www.internic.net/domain/named.root.
    static final List<String> ROOT_HINTS = List.of("198.41.0.4", "170.247.170.2", "192.33.4.12");

    @FunctionalInterface
    interface Transport {
        Message send(String server, Message request, Duration timeout) throws IOException;
    }

    private record Referral(Name zone, List<Name> names, List<String> glue) {}

    private final Transport transport;
    private final List<String> roots;
    private final Consumer<String> trace;
    private final AtomicInteger exchanges = new AtomicInteger();
    private final long started = System.nanoTime();

    IterativeLookup(Transport transport, List<String> roots, Consumer<String> trace) {
        this.transport = transport;
        this.roots = List.copyOf(roots);
        this.trace = trace;
    }

    static Message sendOnNetwork(String server, Message request, Duration timeout) throws IOException {
        SimpleResolver resolver = new SimpleResolver(InetAddress.getByName(server));
        resolver.setTimeout(timeout);
        resolver.setEDNS(0, 1232, Flags.DO, List.of());
        // SimpleResolver retries a truncated UDP response over TCP.
        return resolver.send(request);
    }

    Message resolve(Message query) throws IOException {
        // An authoritative server should answer only from its own view.
        Message iterativeQuery = Message.newQuery(query.getQuestion());
        iterativeQuery.getHeader().unsetFlag(Flags.RD);
        Message response = walk(iterativeQuery, new HashSet<>(), 0);
        response.getHeader().setID(query.getHeader().getID());
        // AD from the network never participates in the local security verdict.
        response.getHeader().unsetFlag(Flags.AD);
        return response;
    }

    private Message walk(Message query, Set<Name> addressStack, int depth) throws IOException {
        if (depth > MAX_ADDRESS_DEPTH) {
            throw new IOException("Nameserver address lookup exceeded its nesting limit");
        }
        Record question = query.getQuestion();
        Name currentZone = Name.root;
        List<String> servers = roots;
        Referral currentReferral = null;
        IOException lastFailure = null;

        for (int hop = 0; hop < MAX_REFERRALS; hop++) {
            Referral nextReferral = null;
            Set<String> tried = new LinkedHashSet<>();
            List<String> candidates = servers;
            boolean triedAddressLookups = false;
            while (true) {
                for (String server : candidates) {
                    if (tried.size() >= MAX_SERVERS_PER_CUT || !tried.add(server)) {
                        continue;
                    }
                    Duration timeout = nextTimeout();
                    trace.accept("Query " + question.getName() + " " + Type.string(question.getType())
                            + " at " + server + " (zone " + currentZone + ")");
                    try {
                        Message response = transport.send(server, query, timeout);
                        if (!response.getHeader().getFlag(Flags.QR)
                                || !question.equals(response.getQuestion())) {
                            throw new IOException("Response does not match the question");
                        }
                        int rcode = response.getRcode();
                        if (response.getHeader().getFlag(Flags.AA)
                                && (rcode == Rcode.NOERROR || rcode == Rcode.NXDOMAIN)) {
                            trace.accept("  Authoritative response: " + Rcode.string(rcode));
                            return response;
                        }
                        if (rcode == Rcode.NOERROR && response.getSection(Section.ANSWER).isEmpty()) {
                            nextReferral = referral(response, question, currentZone);
                            if (nextReferral != null) {
                                break;
                            }
                        }
                        lastFailure = new IOException("Unusable reply from " + server + ": " + Rcode.string(rcode));
                    } catch (IOException failure) {
                        lastFailure = failure;
                        trace.accept("  " + failure.getMessage());
                    }
                }
                if (nextReferral != null) {
                    break;
                }
                if (currentReferral == null || triedAddressLookups || tried.size() >= MAX_SERVERS_PER_CUT) {
                    throw new IOException("No usable reply for " + question.getName()
                            + " at zone " + currentZone, lastFailure);
                }
                // Resolve independent nameserver names when acceptable glue is absent or fails.
                triedAddressLookups = true;
                candidates = resolveNameservers(currentReferral, addressStack, depth);
            }
            currentZone = nextReferral.zone();
            currentReferral = nextReferral;
            servers = nextReferral.glue();
            trace.accept("  Referral to " + currentZone + " via " + nextReferral.names());
        }
        throw new IOException("Referral limit exceeded for " + question.getName());
    }

    private static Referral referral(Message response, Record question, Name currentZone) {
        List<NSRecord> eligible = response.getSection(Section.AUTHORITY).stream()
                .filter(NSRecord.class::isInstance).map(NSRecord.class::cast)
                .filter(ns -> ns.getDClass() == DClass.IN)
                .filter(ns -> question.getName().subdomain(ns.getName()))
                .filter(ns -> ns.getName().subdomain(currentZone) && !ns.getName().equals(currentZone))
                // A DS belongs to the parent side of the cut. Do not chase the cut itself.
                .filter(ns -> question.getType() != Type.DS || !question.getName().equals(ns.getName()))
                .toList();
        Name zone = eligible.stream().map(NSRecord::getName)
                .max(Comparator.comparingInt(Name::labels)).orElse(null);
        if (zone == null) {
            return null;
        }
        List<Name> names = eligible.stream().filter(ns -> ns.getName().equals(zone))
                .map(NSRecord::getTarget).distinct().limit(MAX_SERVERS_PER_CUT).toList();
        List<String> glue = response.getSection(Section.ADDITIONAL).stream()
                .filter(ARecord.class::isInstance).map(ARecord.class::cast)
                .filter(a -> a.getDClass() == DClass.IN
                        && a.getName().subdomain(zone) && names.contains(a.getName()))
                .map(a -> a.getAddress().getHostAddress()).distinct().limit(MAX_SERVERS_PER_CUT).toList();
        return new Referral(zone, names, glue);
    }

    private List<String> resolveNameservers(Referral referral, Set<Name> addressStack, int depth) {
        List<String> addresses = new ArrayList<>();
        for (Name name : referral.names()) {
            // A missing in-zone address would lead back to the same delegation.
            if (name.subdomain(referral.zone()) || !addressStack.add(name)) {
                continue;
            }
            try {
                Message query = Message.newQuery(Record.newRecord(name, Type.A, DClass.IN));
                query.getHeader().unsetFlag(Flags.RD);
                for (Record record : walk(query, addressStack, depth + 1).getSection(Section.ANSWER)) {
                    if (record instanceof ARecord a && a.getName().equals(name) && a.getDClass() == DClass.IN) {
                        addresses.add(a.getAddress().getHostAddress());
                    }
                }
            } catch (IOException failure) {
                trace.accept("  Could not resolve nameserver " + name + ": " + failure.getMessage());
            } finally {
                addressStack.remove(name);
            }
        }
        return addresses.stream().distinct().limit(MAX_SERVERS_PER_CUT).toList();
    }

    private Duration nextTimeout() throws IOException {
        long remaining = LOOKUP_TIMEOUT.toNanos() - (System.nanoTime() - started);
        if (remaining <= 0 || exchanges.incrementAndGet() > MAX_EXCHANGES) {
            throw new IOException("Lookup exhausted its time or query budget");
        }
        return Duration.ofNanos(Math.min(QUERY_TIMEOUT.toNanos(), remaining));
    }
}
