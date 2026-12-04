# MyDig with DNSSEC validation

MyDig can receive a DNS address before it can tell whether the address is authentic. Run the live example and watch the trace continue past the authoritative reply. The extra DS and DNSKEY queries are how the validator obtains the evidence it needs.

The [original Stony Brook project](https://github.com/arunrajansharma/Domain-Name-Service-Resolver-with-DNSSEC) followed referrals and checked parts of the DNSSEC delegation chain. This Java 17 port preserves the live referral walk and applies DNSSEC validation to the requested records. Maven resolves dnsjava 3.6.5 in place of the original bundled 2.1.8 JAR.

Read the [The DNS Answer My Resolver Hadn’t Checked](https://www.learnwitharunrajan.com/blog/how-a-dns-resolver-knows-which-answer-to-trust) alongside the code.

## Requirements

- JDK 17 or newer, Maven 3.9 or newer, and Git
- Access to Maven Central on the first build
- For live queries, outbound IPv4 UDP and TCP port 53 to root and authoritative servers
- An accurate system clock for DNSSEC signature validity checks

## Clone and run

```sh
git clone https://github.com/arunrajanwork/dnssec-validation-demo.git
cd dnssec-validation-demo
mvn -q compile exec:java "-Dexec.args=nic.cz. A"
```

Replace `nic.cz.` with the name to look up and `A` with `NS` or `MX` to ask for another type. A trailing dot makes the DNS name absolute. The CLI treats a name without a trailing dot as absolute too. The trace can vary with the servers reached, records, and TTLs. An example, abbreviated:

```text
Query nic.cz. A at 198.41.0.4 (zone .)
  Referral to cz. via [...]
Query nic.cz. A at 194.0.12.1 (zone cz.)
  Authoritative response: NOERROR
...
Query . DNSKEY at 198.41.0.4 (zone .)
...
Validation nic.cz. A: NOERROR, AD=true

DNSSEC: SECURE
nic.cz.    1800    IN    A    217.31.205.50
```

- **SECURE** means dnsjava authenticated the answer and any alias hops using the local trust anchor.
- **INSECURE** means dnsjava returned an answer without authenticating it. An unsigned delegation is one reason this can happen. The CLI prints the result with that label.
- **Lookup failed** means the CLI did not obtain a usable result. The trace shows whether a server did not respond, the name or record was absent, or the validator returned an error. An answer that fails validation is never printed as an insecure success.

If direct DNS is blocked on your network, use the offline commands below. The live command deliberately starts from root hints and does not fall back to the operating system's recursive resolver.

## Read the implementation in this order

| File | Responsibility |
| --- | --- |
| [MyDig.java](src/main/java/demo/MyDig.java) | Parse the query, load the root trust anchor, connect dnsjava's validating resolver to the iterative transport, print the trace as it runs, and print answer records after lookup succeeds. dnsjava's LookupSession handles aliases and answer processing. |
| [IterativeLookup.java](src/main/java/demo/IterativeLookup.java) | Send nonrecursive questions, select referrals, use eligible IPv4 glue, and resolve external nameserver addresses with the same walk. Both the user's query and the validator's DS/DNSKEY queries use this code. |
| [root-anchor.ds](src/main/resources/root-anchor.ds) | Local trust input. It contains IANA's active root key digest (key tag 38696). Root server addresses tell the walker where to start. The trust anchor tells the validator what to trust. |
| [MyDigTest.java](src/test/java/demo/MyDigTest.java) | Feed scripted DNS messages into the real walker and validator, including a signed chain, altered answer, root failover, and an out-of-zone nameserver. |
| [DnssecDemo.java](src/main/java/demo/DnssecDemo.java) | Run the smaller offline signing experiment in which the original signature verifies and changing the address causes rejection. |

A referral answers "where should I ask next?" A parent-side DS record helps answer "which child key can I trust?" The walker uses nameserver addresses for navigation. It clears any upstream AD flag before passing a message to the local validator. dnsjava validates signatures and delegation proofs and sets AD locally. For an exact DS query, the walk stays on the parent side of that delegation.

An optional third argument accepts a local zone-format file with an IN root DS or DNSKEY. The bundled digest is pinned and must be updated when the root key changes. Check [IANA's trust-anchor information](https://www.iana.org/dnssec/files) before changing it. Root hints are an IPv4 subset of the [InterNIC root hints](https://www.internic.net/domain/named.root).

## Test without DNS access

```sh
mvn -q test
mvn -q compile exec:java "-Ddemo.mainClass=demo.DnssecDemo"
```

The first command verifies the integrated query and validation flow with scripted responses. The second prints the independent fixture's successful verification and rejection of a changed address. Both commands work without public DNS after Maven has cached their dependencies.

## Scope and extensions

This is a single-query CLI, with sequential retries, bounded referral hops and alias redirects, and a shared time and query budget for the walk. It uses IPv4 nameserver transport, resolves out-of-zone nameserver A records when usable glue is absent or exhausted, and avoids recursively chasing missing in-zone glue. It does not serve DNS requests, operate a shared cache, refresh hints automatically, or implement automated trust-anchor rollover. Extend the transport and referral tests before adding IPv6 nameserver transport or more advanced retry behavior.
