# Overview

Perl scripts for performing IP to ASN lookups using
[RISwhois dumps](https://ris.ripe.net/docs/ris-whois/#riswhois-dumps)

# Usage

Download data using `./download` which will decompress and convert the dumps
into a binary format suitable for binary searching.

Lookup an IP address using `./lookup.pl <ip>` which will return the ASNs that
are advertising this IP address, in most specific to least specific order,
with the most popular advertisements first.
