#!/usr/bin/perl
# Copyright 2026  Simon Arlott
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

use strict;
use warnings;

use Socket qw(AF_UNSPEC AF_INET AF_INET6 inet_pton);

my $af = AF_UNSPEC;
my $regex;
my $cidr_max = 0;
my $u32_max = 2**32 - 1;

if ($ARGV[0] eq "4") {
	$af = AF_INET;
	$regex = qr/^(\d+)\s+(\d+\.\d+\.\d+\.\d+)\/(\d+)\s+(\d+)$/;
	$cidr_max = 32;
} elsif ($ARGV[0] eq "6") {
	$af = AF_INET6;
	$regex = qr/^(\d+)\s+([0-9a-fA-F:]+)\/(\d+)\s+(\d+)$/;
	$cidr_max = 128;
} else {
	die;
}

foreach (<STDIN>) {
	chomp($_);

	if ($_ =~ $regex) {
		# $1 = ASN
		# $2 = IP
		# $3 = subnet
		# $4 = count
		if ($3 >= 0 && $3 <= $cidr_max && $1 <= $u32_max) {
			print(inet_pton($af, $2).pack("CnN", $3, $4 <= $u32_max ? $4 : $u32_max, $1));
		}
	}
}
