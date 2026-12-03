# DNSSEC validation demo

This Java 17 lab revisits the [2017 MyDig and DNSSEC experiment](https://github.com/arunrajansharma/Domain-Name-Service-Resolver-with-DNSSEC). The original code performed iterative DNS lookups and experimented with DS and DNSKEY validation using a bundled dnsjava 2.1.8 JAR. This rewrite uses Maven and dnsjava 3.6.5 to isolate the signature and delegation checks in a self-contained example.

For an illustrated walkthrough, read [How a DNS Resolver Knows Which Answer to Trust](https://www.learnwitharunrajan.com/blog/how-a-dns-resolver-knows-which-answer-to-trust).

## Requirements

- JDK 17 or newer
- Maven 3.9 or newer
- Access to Maven Central on the first run to download dependencies

## Run

Clone the repository and run the demo:

```sh
git clone https://github.com/arunrajanwork/dnssec-validation-demo.git
cd dnssec-validation-demo
mvn -q compile exec:java
```

Expected output:

```text
Parent DS signature verified
Child DNSKEY matches the authenticated DS and verifies its RRset
Answer verified: www.lab.example. A 192.0.2.42
Changed answer rejected
```

## What the program checks

1. Treat the public key for the fictional parent zone as the locally configured trust anchor. Verify the signature over the parent's DS record set.
2. Compute a DS digest for the child's public key and match it to the authenticated DS. Verify the child DNSKEY record set with that key.
3. Verify the signature over the address record set. Change the illustrative address and verify that the original signature no longer matches.

## Assumptions and scope

The fixture generates short-lived test keys and signatures in memory. There is one child key, one signed delegation, and one address record. No live DNS or external trust anchor is needed after dependencies are available. The program demonstrates a positive-answer validation path and rejection of a changed record. Recursive lookup, denial of existence, caching, and key rollovers are outside this lab.
