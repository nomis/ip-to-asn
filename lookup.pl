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

use Fcntl qw(SEEK_SET SEEK_CUR SEEK_END);
use Socket qw(AF_INET AF_INET6 inet_pton inet_ntop);

if (!defined($ARGV[0])) {
	print("Usage: ", $0, " <ip>\n");
} elsif ($ARGV[0] =~ /\./) {
	print(asn_lookup($ARGV[0], "riswhoisdump.IPv4.db")."\n");
} elsif ($ARGV[0] =~ /:/) {
	print(asn_lookup($ARGV[0], "riswhoisdump.IPv6.db")."\n");
} else {
	die("Invalid IP: ".$ARGV[0]);
}

sub asn_record {
	my ($fh, $rs, $idx) = @_;
	my $buf;

	seek($fh, $rs * $idx, SEEK_SET);
	read($fh, $buf, $rs);

	my $ip = substr($buf, 0, $rs - 7);
	my ($subnet, $count, $asn) = unpack("CnN", substr($buf, $rs - 7));
	return ($ip, $subnet, $count, $asn);
}

sub asn_count {
	my ($fh, $rs) = @_;

	seek($fh, 0, SEEK_END);

	return int(tell($fh) / $rs);
}

sub asn_match {
	my ($fh, $rs, $cidr_min, $cidr_max, @ips) = @_;
	my @results;

	foreach ($cidr_min..$cidr_max) {
		push(@results, asn_match_one($fh, $rs, $_, @ips));
	}

	return @results;
}

sub asn_match_one {
	my ($fh, $rs, $lookup_subnet, @ips) = @_;
	my $total = asn_count($fh, $rs);
	my $begin = 0;
	my $end = $total - 1;
	my $pos = int($begin + ($end - $begin) / 2);
	my @results;

	if ($total == 0) {
		return @results;
	}

	while ($end - $begin > 0 && $pos < $end) {
		my ($ip, $ip_subnet, $count, $asn) = asn_record($fh, $rs, $pos);
		my $cmp = $ip cmp $ips[$ip_subnet > $lookup_subnet ? $ip_subnet : $lookup_subnet];

		if ($cmp == 0) {
			$cmp = $lookup_subnet cmp $ip_subnet;
		}

		if ($cmp < 0) {
			$begin = $pos;
			$pos = int($begin + ($end - $begin + 1) / 2);
		} elsif ($cmp > 0) {
			$end = $pos;
			$pos = int($begin + ($end - $begin + 1) / 2);
		} else {
			last;
		}
	}

	foreach (reverse $begin..$pos) {
		my ($ip, $ip_subnet, $count, $asn) = asn_record($fh, $rs, $_);

		if ($ip eq $ips[$ip_subnet] && $ip_subnet == $lookup_subnet) {
			my @data = ($ip_subnet, $count, $asn);

			push(@results, \@data);
		} else {
			last;
		}
	}

	foreach (($pos+1)..$end) {
		my ($ip, $ip_subnet, $count, $asn) = asn_record($fh, $rs, $_);

		if ($ip eq $ips[$ip_subnet] && $ip_subnet == $lookup_subnet) {
			my @data = ($ip_subnet, $count, $asn);

			push(@results, \@data);
		} else {
			last;
		}
	}

	return @results;
}

sub asn_lookup {
	my ($ip, $filename) = @_;
	my $af;
	my $cidr_min;
	my $cidr_max;
	my $lookup_max;
	my $rs;
	my @ips;
	my @asns;
	my %unique_asns;

	if ($ip =~ /\./) {
		$af = AF_INET;
		$cidr_min = 7;
		$cidr_max = 32;
		$lookup_max = 32;
		$ip = inet_pton($af, $ip);
		$rs = 11;
	} elsif ($ip =~ /:/) {
		$af = AF_INET6;
		$cidr_min = 8;
		$cidr_max = 128;
		$lookup_max = 64;
		$ip = inet_pton($af, $ip);
		$rs = 23;
	} else {
		return "";
	}

	if (!defined($ip)) {
		return "";
	}

	foreach (reverse 0..$cidr_max) {
		if ($_ < $cidr_max) {
			my $pos = int($_ / 8);
			my $before = $pos > 0 ? substr($ip, 0, $pos) : "";
			my $current = substr($ip, $pos, 1);
			my $after = $pos < length($ip) - 1 ? substr($ip, $pos + 1) : "";
			my $move = 8 - ($_ % 8);

			$current = chr(ord($current) >> $move << $move);
			$ip = $before . $current . $after;
		}
		$ips[$_] = $ip;
	}

	my $fh;

	if (!open($fh, "<:mmap:raw", $filename)) {
		return "";
	}

	my @results = sort {
		$b->[0] <=> $a->[0] || $b->[1] <=> $a->[1] || $a->[2] <=> $b->[2]
	} asn_match($fh, $rs, $cidr_min, $lookup_max, @ips);

	close($fh);

	foreach (@results) {
		my ($subnet, $count, $asn) = $_->@*;

		if (!defined($unique_asns{$asn})) {
			$unique_asns{$asn} = 1;
			push(@asns, $asn);
		}
	}

	return join(" ", @asns);
}
