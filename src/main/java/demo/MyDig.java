package demo;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Section;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.Type;
import org.xbill.DNS.dnssec.ValidatingResolver;
import org.xbill.DNS.lookup.LookupResult;
import org.xbill.DNS.lookup.LookupSession;

/** Command-line entry point. Results are printed only after the lookup session finishes. */
public final class MyDig {
    public static void main(String[] args) {
        if (args.length < 2 || args.length > 3) {
            System.err.println("Usage: MyDig <absolute-name> <A|NS|MX> [root-anchor.ds]");
            System.exit(2);
        }
        try {
            Name name = Name.fromString(args[0], Name.root);
            int type = Type.value(args[1].toUpperCase(Locale.ROOT));
            if (type != Type.A && type != Type.NS && type != Type.MX) {
                throw new IllegalArgumentException("Choose query type A, NS, or MX");
            }
            Consumer<String> trace = System.out::println;
            IterativeLookup walk = new IterativeLookup(IterativeLookup::sendOnNetwork,
                    IterativeLookup.ROOT_HINTS, trace);
            try (InputStream anchors = args.length == 3 ? Files.newInputStream(Path.of(args[2]))
                    : MyDig.class.getResourceAsStream("/root-anchor.ds")) {
                if (anchors == null) {
                    throw new IOException("Missing root trust anchor resource");
                }
                long start = System.nanoTime();
                CheckedLookup result = lookup(walk, anchors, name, type, trace);
                System.out.println("\nDNSSEC: " + (result.secure() ? "SECURE" : "INSECURE (no authenticated chain)"));
                if (!result.answer().getAliases().isEmpty()) {
                    System.out.println("Aliases: " + result.answer().getAliases());
                }
                result.answer().getRecords().stream().filter(record -> record.getType() == type)
                        .forEach(System.out::println);
                System.out.printf("Query time: %d ms%n", (System.nanoTime() - start) / 1_000_000);
            }
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
            System.err.println("Lookup interrupted");
            System.exit(1);
        } catch (Exception failure) {
            Throwable cause = failure instanceof ExecutionException ? failure.getCause() : failure;
            System.err.println("Lookup failed: " + cause);
            System.exit(1);
        }
    }

    record CheckedLookup(LookupResult answer, boolean secure) {}

    static CheckedLookup lookup(IterativeLookup walk, InputStream anchors, Name name, int type,
                                Consumer<String> trace) throws IOException, ExecutionException, InterruptedException {
        // ValidatingResolver asks this backend for the original lookup and for its
        // own DS/DNSKEY lookups. Every one uses the same root-to-authority walk.
        ValidatingResolver validator = new ValidatingResolver(new ResolverAdapter((query, executor) -> {
            try {
                return CompletableFuture.completedFuture(walk.resolve(query));
            } catch (IOException failure) {
                return CompletableFuture.failedFuture(failure);
            }
        }));
        validator.getTrustAnchors().clear();
        validator.loadTrustAnchors(anchors);
        if (validator.getTrustAnchors().find(Name.root, DClass.IN) == null) {
            throw new IOException("The trust anchor file must include an IN root DS or DNSKEY");
        }

        // A lookup can follow aliases. Track every validated answer segment.
        AtomicBoolean allSecure = new AtomicBoolean(true);
        ResolverAdapter checked = new ResolverAdapter((query, executor) ->
                validator.sendAsync(query, executor).thenApply(response -> {
                    boolean authenticated = response.getHeader().getFlag(Flags.AD);
                    if (!authenticated) {
                        allSecure.set(false);
                    }
                    trace.accept("Validation " + query.getQuestion().getName() + " "
                            + Type.string(query.getQuestion().getType()) + ": "
                            + Rcode.string(response.getRcode()) + ", AD=" + authenticated);
                    response.getSection(Section.ADDITIONAL).stream()
                            .filter(r -> r.getDClass() == ValidatingResolver.VALIDATION_REASON_QCLASS)
                            .forEach(r -> trace.accept("  " + r.rdataToString()));
                    return response;
                }));

        // Use dnsjava's answer/alias processing, without a system resolver or hosts-file fallback.
        LookupSession session = LookupSession.builder().resolver(checked).maxRedirects(12).build();
        LookupResult result = session.lookupAsync(name, type).toCompletableFuture().get();
        return new CheckedLookup(result, allSecure.get());
    }

    /** Adapts a message-producing function to dnsjava's resolver interface. */
    private static final class ResolverAdapter extends SimpleResolver {
        private final BiFunction<Message, Executor, CompletionStage<Message>> send;

        ResolverAdapter(BiFunction<Message, Executor, CompletionStage<Message>> send) {
            super(InetAddress.getLoopbackAddress());
            this.send = send;
        }

        @Override
        public CompletionStage<Message> sendAsync(Message query, Executor executor) {
            return send.apply(query, executor);
        }
    }
}
