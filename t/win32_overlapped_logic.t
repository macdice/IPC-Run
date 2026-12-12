#!/usr/bin/perl

=pod

=head1 NAME

win32_overlapped_logic.t - IPC::Run::Win32Overlapped against a fake kernel32

=head1 DESCRIPTION

Runs on any platform.  Replaces the Win32::API calls in
IPC::Run::Win32Overlapped with a small in-memory model of kernel32: named
pipes with a 64KB buffer, events, process handles, OVERLAPPED completion and
cancellation, and a flat "heap" that the module reads with its own _peek().
The "child" end of each pipe is driven directly by the test.

This checks the module's state machine, its OVERLAPPED layout (the fake
kernel finds each operation's event through the hEvent field) and
harness_select()'s bookkeeping.  It does not check the Win32::API bindings;
t/win32_overlapped.t does that on Windows.

=cut

use strict;
use warnings;
use Config;
use Test::More;

BEGIN {
    $INC{'Win32API/File.pm'} = __FILE__;
    $INC{'IPC/Run.pm'}       = __FILE__;    ## only _waitpid is needed
}

use IPC::Run::Win32Overlapped;

my $PTR     = $Config{ptrsize};
my $PTR_FMT = $PTR == 8 ? 'Q' : 'L';
my $BUFSIZE = IPC::Run::Win32Overlapped::BUFSIZE();
my $CAP     = 65536;                                  ## fake pipe buffer size

## ---------------------------------------------------------------------------
## Fake kernel
## ---------------------------------------------------------------------------

my $MEM = "\0" x 64;
my %freed;
my %allocated;
my %handles;
my $next_h     = 0x100;
my $last_error = 0;
my %pipes_by_name;
my %ops;          ## ov address => op
our $on_block;    ## called when WaitForMultipleObjects would block forever
my @wfmo_ms;

sub _new_handle { my $h = $next_h; $next_h += 4; $handles{$h} = $_[0]; $h }
sub _err { $last_error = $_[0]; 0 }

sub _event_of_ov {
    my ($ov) = @_;
    return unpack $PTR_FMT, substr( $MEM, $ov + 2 * $PTR + 8, $PTR );
}

sub _signal { my ($h) = @_; $handles{$h}{set} = 1 if $h && $handles{$h} }

sub _complete {
    my ( $op, $n, $err ) = @_;
    @$op{qw( done n err )} = ( 1, $n, $err || 0 );
    _signal( $op->{event} );
}

## Move data between the pipe and pending server operations.
sub progress {
    my ($p) = @_;
    my $op = $p->{pending};
    return unless $op && !$op->{done};
    if ( $op->{kind} eq 'read' ) {
        if ( length $p->{data} ) {
            my $chunk = substr( $p->{data}, 0, $op->{len}, '' );
            substr( $MEM, $op->{buf}, length $chunk ) = $chunk;
            _complete( $op, length $chunk );
        }
        elsif ( !$p->{client_open} ) {
            _complete( $op, 0, 109 );    ## ERROR_BROKEN_PIPE
        }
    }
    else {
        if ( !$p->{client_open} ) {
            _complete( $op, $op->{moved}, 232 );    ## ERROR_NO_DATA
            return;
        }
        my $room = $CAP - length $p->{data};
        my $left = $op->{len} - $op->{moved};
        my $take = $room < $left ? $room : $left;
        $p->{data} .= substr( $MEM, $op->{buf} + $op->{moved}, $take );
        $op->{moved} += $take;
        _complete( $op, $op->{len} ) if $op->{moved} == $op->{len};
    }
}

sub child_write { my ( $p, $d ) = @_; $p->{data} .= $d; progress($p) }

sub child_read {
    my ( $p, $n ) = @_;
    my $got = '';
    while (1) {
        my $want = defined $n ? $n - length $got : length $p->{data};
        last if $want <= 0;
        my $chunk = substr( $p->{data}, 0, $want, '' );
        last unless length $chunk;
        $got .= $chunk;
        progress($p);
    }
    return $got;
}

sub child_close { my ($p) = @_; $p->{client_open} = 0; progress($p) }

my %fake = (
    GetProcessHeap => sub { 1 },
    HeapAlloc      => sub {
        my ( undef, $flags, $size ) = @_;
        my $addr = length $MEM;
        $MEM .= "\0" x ( $size + 16 );
        $allocated{$addr} = 1;
        return $addr;
    },
    HeapFree => sub {
        my ( undef, undef, $addr ) = @_;
        die "double free of $addr" if $freed{$addr}++;
        delete $allocated{$addr};
        1;
    },
    CopyToHeap => sub {
        my ( $dst, $src, $len ) = @_;
        die "CopyToHeap: short source" if length $src < $len;
        substr( $MEM, $dst, $len ) = substr( $src, 0, $len );
        return;
    },
    CreateEvent => sub {
        my ( undef, $manual, $initial ) = @_;
        die "event must be manual-reset" unless $manual;
        return _new_handle( { type => 'event', set => $initial ? 1 : 0 } );
    },
    CreateNamedPipe => sub {
        my ( $name, $open_mode, $pipe_mode, $instances ) = @_;
        die "pipe not overlapped"         unless $open_mode & 0x40000000;
        die "remote clients not rejected" unless $pipe_mode & 0x8;
        die "pipe $name exists" if $pipes_by_name{$name};
        my $p = {
            name        => $name,
            parent_dir  => ( $open_mode & 1 ) ? 'r' : 'w',
            data        => '',
            client_open => 0,
        };
        $pipes_by_name{$name} = $p;
        $p->{server} = _new_handle( { type => 'server', pipe => $p } );
        return $p->{server};
    },
    CreateFile => sub {
        my ( $name, $access ) = @_;
        my $p    = $pipes_by_name{$name} or return _err(2) || ~0;
        my $need = $p->{parent_dir} eq 'r' ? 0x40000000 : 0x80000000;
        die "child end lacks access" unless $access & $need;
        $p->{client_open} = 1;
        return $p->{client} = _new_handle( { type => 'client', pipe => $p } );
    },
    ConnectNamedPipe => sub { _err(535) },    ## ERROR_PIPE_CONNECTED
    ReadFile         => sub {
        my ( $h, $buf, $len, undef, $ov ) = @_;
        my $p = $handles{$h}{pipe};
        die "ReadFile on writer" unless $p->{parent_dir} eq 'r';
        die "second operation outstanding" if $p->{pending} && !$p->{pending}{done};
        my $op = $ops{$ov} = $p->{pending} = {
            kind => 'read', buf => $buf, len => $len, event => _event_of_ov($ov), pipe => $p,
        };
        $handles{ $op->{event} }{set} = 0;
        progress($p);

        if ( $op->{done} ) {
            return 1 unless $op->{err};
            delete $p->{pending};
            return _err( $op->{err} );
        }
        return _err(997);    ## ERROR_IO_PENDING
    },
    WriteFile => sub {
        my ( $h, $buf, $len, undef, $ov ) = @_;
        my $p = $handles{$h}{pipe};
        die "WriteFile on reader" unless $p->{parent_dir} eq 'w';
        die "second operation outstanding" if $p->{pending} && !$p->{pending}{done};
        return _err(232) unless $p->{client_open};
        my $op = $ops{$ov} = $p->{pending} = {
            kind  => 'write',           buf  => $buf, len => $len, moved => 0,
            event => _event_of_ov($ov), pipe => $p,
        };
        $handles{ $op->{event} }{set} = 0;
        progress($p);
        return 1 if $op->{done};
        return _err(997);
    },
    GetOverlappedResult => sub {
        my ( $h, $ov, $nbytes, $wait ) = @_;
        my $op = $ops{$ov} or die "GetOverlappedResult: unknown OVERLAPPED";
        unless ( $op->{done} ) {
            return _err(996) unless $wait;    ## ERROR_IO_INCOMPLETE
            $on_block->() if $on_block;
            die "GetOverlappedResult would block forever" unless $op->{done};
        }
        substr( $MEM, $nbytes, 4 ) = pack 'L', $op->{n};
        return $op->{err} ? _err( $op->{err} ) : 1;
    },
    CancelIoEx => sub {
        my ( $h, $ov ) = @_;
        my $op = $ops{$ov};
        return _err(1168) unless $op && !$op->{done};    ## ERROR_NOT_FOUND
        _complete( $op, 0, 995 );                        ## ERROR_OPERATION_ABORTED
        1;
    },
    WaitForSingleObject => sub {
        my ( $h, $ms ) = @_;
        my $o = $handles{$h} or die "wait on closed handle $h";
        return ( $o->{set} || $o->{exited} ) ? 0 : 0x102;
    },
    WaitForMultipleObjects => sub {
        my ( $n, $array, $all, $ms ) = @_;
        push @wfmo_ms, $ms;
        die "more than 64 handles" if $n > 64;
        my @h = unpack "${PTR_FMT}$n", $array;
        for my $try ( 1 .. 2 ) {
            for my $i ( 0 .. $#h ) {
                my $o = $handles{ $h[$i] } or die "wait on closed handle $h[$i]";
                return $i if $o->{set} || $o->{exited};
            }
            last unless $ms == 0xFFFFFFFF && $on_block && $try == 1;
            $on_block->();
        }
        die "WaitForMultipleObjects would block forever" if $ms == 0xFFFFFFFF;
        return 0x102;    ## WAIT_TIMEOUT
    },
    OpenProcess => sub {
        my ( undef, undef, $pid ) = @_;
        return _new_handle( { type => 'process', pid => $pid, exited => 0 } );
    },
    CloseHandle => sub {
        my ($h) = @_;
        my $o = delete $handles{$h} or die "CloseHandle($h): not open";
        if ( $o->{type} eq 'server' ) {
            my $p = $o->{pipe};
            die "server closed with an operation in flight"
              if $p->{pending} && !$p->{pending}{done};
            delete $pipes_by_name{ $p->{name} };
        }
        1;
    },
);

{
    no warnings 'redefine';
    *IPC::Run::Win32Overlapped::_load       = sub { 1 };
    *IPC::Run::Win32Overlapped::_loaded     = sub { 1 };
    *IPC::Run::Win32Overlapped::_last_error = sub { $last_error };
    *IPC::Run::Win32Overlapped::_peek       = sub { substr $MEM, $_[0], $_[1] };
    *IPC::Run::Win32Overlapped::_api        = sub {
        my $name = shift;
        my $f    = $fake{$name} or die "fake kernel32 lacks $name";
        return $f->(@_);
    };
    my $fd = 1000;
    *Win32API::File::OsFHandleOpenFd = sub { $fd++ };
    *IPC::Run::_waitpid              = sub {
        my ($kid) = @_;
        my $o = $handles{ $kid->{WIN32_WAIT_HANDLE} || 0 };
        $kid->{RESULT} = 0 if $kid->{EXITED};
    };
}

sub new_pipe {
    my ( $dir, %opt ) = @_;
    my ( $obj, $fd )  = IPC::Run::Win32Overlapped->new_pipe( dir => $dir, %opt );
    return ( $obj, $pipes_by_name{ $obj->{NAME} }, $fd );
}

## Leave the pipe nearly full, so that the next write stays outstanding.
sub prefill {
    my ( $w, $p ) = @_;
    $w->write( 'p' x 100 );
    die "prefill did not complete" unless $w->ready;
}

sub open_handles {
    scalar grep { $_->{type} ne 'client' } values %handles;
}

## ---------------------------------------------------------------------------
## Reader
## ---------------------------------------------------------------------------

{
    my ( $r, $p, $fd ) = new_pipe('r');
    ok( defined $fd,       'reader: child fd' );
    ok( $p->{client_open}, 'reader: child end connected' );
    ok( $r->is_reader,     'reader: is_reader' );
    ok( !$r->ready,        'reader: not ready with no data' );
    ok( defined $r->event, 'reader: read outstanding' );

    child_write( $p, 'abc' );
    ok( $r->ready, 'reader: ready after child writes (event found via hEvent)' );
    is( $r->read, 'abc', 'reader: data' );
    ok( defined $r->event, 'reader: next read started' );

    my $big = join '', map chr( $_ % 251 ), 1 .. 70_000;
    child_write( $p, $big );
    my $got = '';
    while ( length $got < length $big ) {
        last unless $r->ready;
        $got .= $r->read;
    }
    ok( $got eq $big, 'reader: 70000 bytes arrive in buffer-sized pieces' );

    ok( !defined $r->read, 'reader: undef while nothing is ready' );

    child_close($p);
    ok( $r->ready, 'reader: ready at EOF' );
    is( $r->read, '', 'reader: EOF' );
    is( $r->read, '', 'reader: EOF is sticky' );
    $r->close;
    is( $r->{STATE}, 'closed', 'reader: closed' );
}

{
    my ( $r, $p ) = new_pipe( 'r', binmode => 0 );
    child_write( $p, "a\r\nb\r\n" );
    is( $r->read, "a\nb\n", 'text mode: \r removed' );
    child_write( $p, "\r" );
    ok( !defined $r->read, 'text mode: a lone \r is not EOF' );
    child_write( $p, "c" );
    is( $r->read, 'c', 'text mode: later data' );
    $r->close;
}

{
    my ( $r, $p ) = new_pipe('r');
    $r->ready;
    ok( defined $r->event, 'cancel: read outstanding' );
    $r->close;
    is( $r->{STATE}, 'closed', 'cancel: outstanding read cancelled and pipe closed' );
}

## ---------------------------------------------------------------------------
## Writer
## ---------------------------------------------------------------------------

{
    my ( $w, $p ) = new_pipe('w');
    ok( !$w->is_reader, 'writer: !is_reader' );
    ok( $w->ready,      'writer: ready when idle' );
    is( $w->write('hello'), 5, 'writer: small write taken' );
    ok( $w->ready, 'writer: small write completed at once' );
    is( child_read($p), 'hello', 'writer: child got it' );

    my $big    = join '', map chr( $_ % 253 ), 1 .. 200_000;
    my $sent   = 0;
    my $recv   = '';
    my $rounds = 0;
    while ( $sent < length $big ) {
        die "no progress" if ++$rounds > 1000;
        if ( $w->ready ) {
            my $n = $w->write( substr $big, $sent );
            ok( 0, "writer: write returned undef" ), last unless defined $n;
            $sent += $n;
        }
        else {
            is( $w->write('x'), 0, 'writer: busy write takes nothing' ) if $rounds == 2;
            $recv .= child_read( $p, 10_000 );
        }
    }
    $recv .= child_read($p) for 1 .. 3;
    $w->ready;
    $recv .= child_read($p);
    ok( $recv eq $big, 'writer: 200000 bytes delivered in order' );
    ok( $w->ready,     'writer: idle again' );

    child_close($p);
    ok( !defined $w->write('more'), 'writer: undef after the child closes (EPIPE)' );
    $w->close;
}

{
    my ( $w, $p ) = new_pipe( 'w', binmode => 0 );
    is( $w->write("a\r\nb"), 4,      'text mode write: all input taken' );
    is( child_read($p),      "a\nb", 'text mode write: \r removed' );
    is( $w->write("\r\r"),   2,      'text mode write: all-\r chunk consumed' );
    $w->close;
}

{
    my ( $w, $p ) = new_pipe('w');
    my $s = "\x{e9}" x 10;
    utf8::upgrade($s);
    is( $w->write("\xe9"),           1,                      'byte string: 1 byte taken' );
    is( child_read($p),              "\xe9",                 'byte string: sent as is' );
    is( $w->write($s),               20,                     'UTF-8-flagged string: 20 bytes taken, not 10 characters' );
    is( child_read($p),              "\xc3\xa9" x 10,        'UTF-8-flagged string: sent as its UTF-8 bytes, like WriteFile/POSIX::write' );
    is( $w->write("\x{263a}\x{e9}"), 5,                      'wide chars: 5 bytes taken' );
    is( child_read($p),              "\xe2\x98\xba\xc3\xa9", 'wide chars: sent as UTF-8' );

    ## Feed it the way pipe_writer() does, discarding the returned number of
    ## bytes under "use bytes", with chunks that end mid-character.  The
    ## child must get each byte exactly once.
    my $long = "\x{263a}x" x 30_000;    ## 120000 bytes
    my $want = $long;
    utf8::encode($want);
    my $got = '';
    while ( do { use bytes; length $long } ) {
        if ( $w->ready ) {
            my $n = $w->write($long);
            die "write failed" unless defined $n;
            use bytes;
            substr( $long, 0, $n, '' );
        }
        $got .= child_read($p);
    }
    $w->ready;
    $got .= child_read($p);
    is( length $got, length $want, 'pipe_writer-style loop: no bytes lost or repeated' );
    ok( $got eq $want, 'pipe_writer-style loop: content intact' );
    $w->close;
    child_read($p);
    ok( $w->linger || $w->{STATE} eq 'closed', 'wide chars: closed' );
}

## A write still in flight at close() lingers until the child reads it
{
    my ( $w, $p ) = new_pipe('w');
    prefill( $w, $p );
    $w->write( 'z' x $BUFSIZE );
    ok( defined $w->event, 'linger: write outstanding' );
    $w->close;
    ok( $w->lingering, 'linger: close() deferred' );
    ok( !$w->linger,   'linger: not released while the write is pending' );
    is( length child_read($p), 100 + $BUFSIZE, 'linger: child gets every byte' );
    ok( $w->linger,     'linger: released once the write completes' );
    ok( !$w->lingering, 'linger: no longer lingering' );
}

## ---------------------------------------------------------------------------
## harness_select / harness_drain / harness_cleanup
## ---------------------------------------------------------------------------

sub fake_harness {
    my (@ops) = @_;
    my $kid   = { PID => 4242, OPS => [@ops] };
    my $h     = { RIN => '',   WIN => '', EIN => '', KIDS => [$kid], PIPES => [@ops] };
    for (@ops) {
        vec( $h->{ $_->{OVERLAPPED}->is_reader ? 'RIN' : 'WIN' }, $_->{FD}, 1 ) = 1;
    }
    return ( $h, $kid );
}

sub kid_exits { my ($kid) = @_; $kid->{EXITED} = 1; $handles{ $kid->{WIN32_WAIT_HANDLE} }{exited} = 1 }

{
    my ( $r, $rp ) = new_pipe('r');
    my ( $w, $wp ) = new_pipe('w');
    my $rop = { FD => 5, TYPE => '>', OVERLAPPED => $r };
    my $wop = { FD => 6, TYPE => '<', OVERLAPPED => $w };
    my ( $h, $kid ) = fake_harness( $rop, $wop );

    @wfmo_ms = ();
    my $n = IPC::Run::Win32Overlapped::harness_select( $h, 0.25 );
    is( $n, 1, 'select: idle writer is ready at once' );
    ok( vec( $h->{WOUT},  6, 1 ), 'select: WOUT bit for writer' );
    ok( !vec( $h->{ROUT}, 5, 1 ), 'select: no ROUT bit without data' );
    is_deeply( \@wfmo_ms, [0], 'select: zero timeout when something is ready' );

    ## Pause the writer (as IPC::Run does when input runs dry) with a write
    ## still outstanding.
    prefill( $w, $wp );
    $w->write( 'q' x $BUFSIZE );
    ok( defined $w->event, 'select: paused writer has a write outstanding' );
    vec( $h->{WIN}, 6, 1 ) = 0;
    @wfmo_ms = ();
    $n       = IPC::Run::Win32Overlapped::harness_select( $h, 0.25 );
    is( $n, 0, 'select: timeout with nothing ready' );
    is_deeply( \@wfmo_ms, [250], 'select: timeout passed in ms' );
    ok( defined $kid->{WIN32_WAIT_HANDLE}, 'select: waits on the kid process too' );

    child_write( $rp, 'out' );
    $n = IPC::Run::Win32Overlapped::harness_select( $h, undef );
    is( $n, 1, 'select: reader ready' );
    ok( vec( $h->{ROUT},  5, 1 ), 'select: ROUT bit for reader' );
    ok( !vec( $h->{WOUT}, 6, 1 ), 'select: paused writer not reported' );
    is( $r->read, 'out', 'select: data readable' );

    ## Paused writer's outstanding write completes: the wait must wake up.
    child_read($wp);
    @wfmo_ms = ();
    $n       = IPC::Run::Win32Overlapped::harness_select( $h, undef );
    is( scalar @wfmo_ms, 1, 'select: woke for paused writer completion' );

    ## Anything other than an overlapped pipe in the wait set is an error.
    vec( $h->{RIN}, 99, 1 ) = 1;
    eval { IPC::Run::Win32Overlapped::harness_select( $h, 0 ) };
    like( $@, qr/not overlapped pipes/, 'select: other fds rejected' );
    vec( $h->{RIN}, 99, 1 ) = 0;

    kid_exits($kid);
    IPC::Run::Win32Overlapped::harness_select( $h, 0 );
    ok( defined $kid->{RESULT}, 'select: exited kid reaped' );

    $r->close;
    $w->close;
    IPC::Run::Win32Overlapped::harness_drain($h);
    IPC::Run::Win32Overlapped::harness_cleanup($h);
    ok( !defined $kid->{WIN32_WAIT_HANDLE}, 'cleanup: process handle closed' );
}

## drain: the kid reads the lingering data while we wait
{
    my ( $w, $wp ) = new_pipe('w');
    my $wop = { FD => 7, TYPE => '<', OVERLAPPED => $w };
    my ( $h, $kid ) = fake_harness($wop);
    IPC::Run::Win32Overlapped::harness_select( $h, 0 );    ## opens kid handle
    prefill( $w, $wp );
    $w->write( 'd' x $BUFSIZE );
    $w->close;
    ok( $w->lingering, 'drain: write lingering' );
    my $got = '';
    local $on_block = sub { $got .= child_read($wp) };
    IPC::Run::Win32Overlapped::harness_drain($h);
    ok( !$w->lingering, 'drain: lingering write finished' );
    is( length $got, 100 + $BUFSIZE, 'drain: kid got all data' );
    kid_exits($kid);
    IPC::Run::_waitpid($kid);
    IPC::Run::Win32Overlapped::harness_cleanup($h);
}

## drain: the kid has exited, so the lingering write is cancelled, not waited on
{
    my ( $w, $wp ) = new_pipe('w');
    my $wop = { FD => 8, TYPE => '<', OVERLAPPED => $w };
    my ( $h, $kid ) = fake_harness($wop);
    IPC::Run::Win32Overlapped::harness_select( $h, 0 );
    prefill( $w, $wp );
    $w->write( 'e' x $BUFSIZE );
    $w->close;
    kid_exits($kid);
    local $on_block = sub { die "blocked although the kid is gone" };
    IPC::Run::Win32Overlapped::harness_drain($h);
    is( $w->{STATE}, 'closed', 'drain: cancelled once the kid is gone' );
    IPC::Run::Win32Overlapped::harness_cleanup($h);
}

is( open_handles(),         0, 'no parent-side handles leaked' );
is( scalar keys %allocated, 0, 'no heap blocks leaked' );

done_testing;
