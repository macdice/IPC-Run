#!/usr/bin/perl

=pod

=head1 NAME

win32_overlapped.t - IPC::Run with native overlapped pipes on Win32

=head1 DESCRIPTION

Exercises IPC::Run::Win32Overlapped: harnesses whose SCALAR and CODE
redirections use named pipes with overlapped I/O instead of pumper processes
and sockets.  start()/finish() are used rather than run() so that run()'s
temporary-file optimization does not take over.

=cut

use strict;
use warnings;

use Test::More;

BEGIN {
    plan skip_all => 'Win32 only' unless $^O eq 'MSWin32';
    plan skip_all => 'Win32::API not installed'
      unless eval { require Win32::API; 1 };
    $IPC::Run::Win32Overlapped::ENABLE = 1;
}

use IPC::Run qw( start finish pump run timeout binary );
use IPC::Run::Win32Overlapped;
use Time::HiRes qw( time );

ok( IPC::Run::Win32Overlapped::enabled(), 'overlapped pipes are enabled' );

my @perl = ($^X);

## A child perl writes "\n" as "\r\n" unless its handle is in binmode, and
## IPC::Run keeps the \r by default (as the pumpers do).  So children that
## print text use binmode, to make the expected output exact.

sub native_pipes {
    my ($h) = @_;
    return scalar grep { $_->{OVERLAPPED} }
      map { @{ $_->{OPS} } } @{ $h->{KIDS} };
}

## A UTF-8-flagged input string reaches the child as its UTF-8 bytes, as it
## does through run()'s temp files and on Unix.
{
    my $in = "caf\x{e9}\n";
    utf8::upgrade($in);
    my $out = '';
    my $h   = start [ @perl, '-e', 'binmode STDIN; binmode STDOUT; local $/; print unpack q{H*}, <STDIN>' ],
      '<', binary, \$in, '>', \$out;
    ok( native_pipes($h), 'UTF-8 input: native pipes' );
    ok( $h->finish,       'UTF-8 input: finish' );
    is( $out, '636166c3a90a', 'UTF-8 input: child got UTF-8 bytes' );
}

## run() uses native pipes too, instead of its temp-file optimization
{
    my $h = IPC::Run::harness [ @perl, '-e', 'print 1' ], '<', \'x', '>', \my $o;
    IPC::Run::Win32Helper::optimize($h);
    ok(
        !grep( { $_->{SEND_THROUGH_TEMP_FILE} || $_->{RECV_THROUGH_TEMP_FILE} }
            map { @{ $_->{OPS} } } @{ $h->{KIDS} } ),
        'run(): no temp files when overlapped pipes are enabled'
    );

    my $in  = join '', map "$_\n", 1 .. 50_000;
    my $out = '';
    my $err = '';
    ok(
        run(
            [ @perl, '-e', 'binmode STDIN; binmode STDOUT; print while <STDIN>; print STDERR "e"' ],
            '<', binary, \$in, '>', binary, \$out, '2>', \$err
        ),
        'run()'
    );
    is( length $out, length( join '', map "$_\n", 1 .. 50_000 ), 'run(): stdout' );
    is( $err,        'e',                                        'run(): stderr' );
}

## Output to a SCALAR
{
    my $out = '';
    my $h   = start [ @perl, '-e', 'binmode STDOUT; print "hello\n"' ], '>', \$out;
    ok( native_pipes($h), 'stdout uses a native pipe' );
    ok( $h->finish,       'finish' );
    is( $out, "hello\n", 'stdout captured' );
}

## stdout and stderr separately
{
    my ( $out, $err ) = ( '', '' );
    my $h = start [ @perl, '-e', 'binmode STDOUT; binmode STDERR; print STDOUT "out\n"; print STDERR "err\n"' ],
      '>', \$out, '2>', \$err;
    is( native_pipes($h), 2, 'stdout and stderr use native pipes' );
    ok( $h->finish, 'finish' );
    is( $out, "out\n", 'stdout' );
    is( $err, "err\n", 'stderr' );
}

## Large round trip through stdin and stdout, both directions busy at once
{
    my $expected = join '', map { sprintf "%07d abcdefghijklmnopqrstuvwxyz\n", $_ } 1 .. 100_000;
    my $in       = $expected;                                                                     ## IPC::Run consumes $in as it feeds the child
    my $out      = '';
    my $h        = start [ @perl, '-e', 'binmode STDIN; binmode STDOUT; print while <STDIN>' ],
      '<', \$in, '>', \$out;
    is( native_pipes($h), 2, 'stdin and stdout use native pipes' );
    ok( $h->finish, 'finish' );
    is( length $out, length $expected, 'round trip: length' );
    ok( $out eq $expected, 'round trip: content' );
}

## Output to a CODE ref
{
    my $got   = '';
    my $calls = 0;
    my $h     = start [ @perl, '-e', 'binmode STDOUT; $| = 1; print "$_\n" for 1 .. 5' ],
      '>', sub { $got .= $_[0]; ++$calls };
    ok( $h->finish, 'finish' );
    is( $got, join( '', map "$_\n", 1 .. 5 ), 'CODE sink got everything' );
    ok( $calls >= 1, 'CODE sink called' );
}

## Interactive pump()
{
    my ( $in, $out ) = ( '', '' );
    my $h = start [ @perl, '-e', 'binmode STDOUT; $| = 1; while (<STDIN>) { print uc }' ],
      \$in, \$out, timeout(30);
    $in = "foo\n";
    pump $h until $out =~ /FOO\n/;
    is( $out, "FOO\n", 'pump: first reply' );
    $in = "bar\n";
    pump $h until $out =~ /BAR\n/;
    is( $out, "FOO\nBAR\n", 'pump: second reply' );
    ok( $h->finish, 'finish after pump' );
}

## Child exits without reading its stdin: must not hang or die
{
    my $in  = 'x' x 5_000_000;
    my $out = '';
    my $h   = start [ @perl, '-e', 'print "bye"; exit 3' ], '<', \$in, '>', \$out,
      timeout(60);
    $h->finish;
    is( $h->result, 3,     'early exit: exit code' );
    is( $out,       'bye', 'early exit: output' );
}

## The last input write is still in flight when stdin is closed.  The child
## must still get all of it, then EOF.
{
    my $in  = 'y' x 300_000;
    my $out = '';
    my $h   = start [ @perl, '-e', 'binmode STDIN; local $/; my $s = <STDIN>; print length $s' ],
      '<', \$in, '>', \$out, timeout(60);
    ok( $h->finish, 'finish' );
    is( $out, 300_000, 'child read all input, then EOF' );
}

## Only stdin redirected
{
    my $in = "z\n" x 1000;
    my $h  = start [ @perl, '-e', 'my $n = () = <STDIN>; exit( $n == 1000 ? 0 : 1 )' ],
      '<', \$in, timeout(60);
    ok( $h->finish, 'stdin only' );
}

## A child exiting wakes the loop promptly
{
    my $out = '';
    my $h   = start [ @perl, '-e', 'print "x"' ], '>', \$out;
    my $t0  = time;
    $h->finish;
    ok( time - $t0 < 5, 'finish returned promptly' );
}

## Timeout while the child is silent
{
    my $out = '';
    my $h   = start [ @perl, '-e', 'sleep 30' ], '>', \$out, timeout(1);
    my $t0  = time;
    eval { $h->finish };
    like( $@, qr/timeout/i, 'timeout fires' );
    ok( time - $t0 < 15, 'timeout fired in time' );
    $h->kill_kill;
}

## Pipeline: only the ends touch the parent
{
    my $out = '';
    my $h   = start [ @perl, '-e', 'binmode STDOUT; print "a\nb\n"' ], '|',
      [ @perl, '-e', 'binmode STDOUT; print uc while <STDIN>' ], '>', \$out;
    ok( $h->finish, 'pipeline' );
    is( $out, "A\nB\n", 'pipeline output' );
}

## Text mode, binary(0): \r is removed, as with the pumper processes
{
    my $out = '';
    my $h   = start [ @perl, '-e', 'binmode STDOUT; print "a\r\nb\r\n"' ],
      '>', binary(0), \$out;
    ok( $h->finish, 'finish' );
    is( $out, "a\nb\n", 'text mode output' );
}

## Binary mode keeps \r (binary is explicit: older IPC::Run defaulted to text)
{
    my $out = '';
    my $h   = start [ @perl, '-e', 'binmode STDOUT; print "a\r\nb\r\n"' ], '>', binary, \$out;
    ok( $h->finish, 'finish' );
    is( $out, "a\r\nb\r\n", 'binary output' );
}

## Several kids at once
{
    my @h;
    my @out = ('') x 10;
    for my $i ( 0 .. 9 ) {
        push @h, start [ @perl, '-e', "print $i" ], '>', \$out[$i];
    }
    $_->finish for @h;
    is( join( ',', @out ), join( ',', 0 .. 9 ), 'parallel harnesses' );
}

## A harness can be restarted
{
    my $out = '';
    my $h   = IPC::Run::harness [ @perl, '-e', 'print "again"' ], '>', \$out;
    for ( 1 .. 2 ) {
        $out = '';
        $h->start;
        $h->finish;
        is( $out, 'again', "restart $_" );
    }
}

## '>pipe' still returns a socket that select() works on
{
    my $h   = start [ @perl, '-e', 'print "sock"' ], '>pipe', \*CHILD_OUT;
    my $rin = '';
    vec( $rin, fileno CHILD_OUT, 1 ) = 1;
    my $n = select( my $rout = $rin, undef, undef, 10 );
    ok( $n > 0, '>pipe handle is select()able' );
    my $got = join '', <CHILD_OUT>;
    is( $got, 'sock', '>pipe output' );
    close CHILD_OUT;
    $h->finish;
}

done_testing;
