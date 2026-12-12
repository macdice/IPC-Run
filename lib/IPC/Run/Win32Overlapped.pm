package IPC::Run::Win32Overlapped;

=pod

=head1 NAME

IPC::Run::Win32Overlapped - native overlapped-I/O pipes for IPC::Run on Win32

=head1 SYNOPSIS

    C:\> set IPCRUN_WIN32_OVERLAPPED=1
    C:\> perl my_app_that_uses_IPC_Run.pl

=head1 DESCRIPTION

By default IPC::Run on Win32 connects each redirected child handle to the
parent through a helper "pumper" process and a loopback TCP socket, because
select() only works on sockets on Win32.  Each pumper is a whole perl
process, so starting a harness is slow.

When this module is enabled, IPC::Run instead gives the child one end of a
local named pipe and keeps the other end, opened for overlapped I/O, in the
parent.  The parent then waits for I/O completion and child exit together with
WaitForMultipleObjects().  No helper processes or sockets are involved.

The rest of IPC::Run still thinks in select() terms, so this module presents
each pipe as "readable" or "writable":

=over

=item *

an output pipe (child to parent) always has one read outstanding.  It is
readable once that read has completed (with data, EOF, or an error).

=item *

an input pipe (parent to child) is writable when no write is outstanding.  A
write copies up to one buffer's worth of data and starts writing it, so the
caller can drop those bytes at once.

=back

The OVERLAPPED structures and I/O buffers are allocated from the process heap,
not from Perl scalars, so that Perl cannot move or free them while the kernel
still owns them.

=head2 Enabling

The native path is used only when all of these are true:

=over

=item *

C<$^O> is C<MSWin32>.

=item *

L<Win32::API> can be loaded.  It is not a hard prerequisite of IPC::Run.

=item *

The harness has no IPC::Run::IO objects (from C<io()>).  IPC::Run waits on
those with select(), which can't be combined with these pipes in one wait,
so such a harness uses the pumper processes for all of its pipes.

=item *

The environment variable C<IPCRUN_WIN32_OVERLAPPED> is set to a true value,
or C<$IPC::Run::Win32Overlapped::ENABLE> is set to a true value before the
harness is started.  This is opt-in while the code gains real-world
exposure.

=back

It applies only to pipes that IPC::Run itself reads or writes: input from a
SCALAR or CODE ref, and output to a SCALAR or CODE ref.  The C<< <pipe >> and
C<< >pipe >> redirections still return sockets, because their documented
contract is that the caller can select() on the returned handle.

When this module is enabled, run() also uses these pipes instead of its
temporary-file optimization (see L<IPC::Run::Win32Helper>), which existed
only to avoid starting pumper processes.

In text mode (C<binary(0)>) the temporary files turned C<\n> into C<\r\n>
on the way in and C<\r\n> into C<\n> on the way out; these pipes, like
the pumpers, remove every C<\r> instead (see L</Text mode>).

=head2 Text mode

Without binmode, the pumper processes delete every C<\r> from data flowing in
either direction.  This module does exactly the same, for compatibility.

=cut

use strict;
use warnings;
use Carp;
use Config;
use Fcntl qw( O_RDONLY O_WRONLY );
use IPC::Run::Debug;
use Time::HiRes ();

use vars qw( $VERSION $ENABLE );

BEGIN {
    $VERSION = '20260402.0';
}

use constant BUFSIZE => 65536;

use constant {
    ERROR_BROKEN_PIPE        => 109,
    ERROR_NO_DATA            => 232,
    ERROR_PIPE_NOT_CONNECTED => 233,
    ERROR_PIPE_CONNECTED     => 535,
    ERROR_OPERATION_ABORTED  => 995,
    ERROR_IO_INCOMPLETE      => 996,
    ERROR_IO_PENDING         => 997,
    ERROR_NOT_FOUND          => 1168,

    PIPE_ACCESS_INBOUND           => 0x00000001,
    PIPE_ACCESS_OUTBOUND          => 0x00000002,
    FILE_FLAG_FIRST_PIPE_INSTANCE => 0x00080000,
    FILE_FLAG_OVERLAPPED          => 0x40000000,
    PIPE_TYPE_BYTE                => 0x00000000,
    PIPE_READMODE_BYTE            => 0x00000000,
    PIPE_WAIT                     => 0x00000000,
    PIPE_REJECT_REMOTE_CLIENTS    => 0x00000008,

    GENERIC_READ          => 0x80000000,
    GENERIC_WRITE         => 0x40000000,
    FILE_READ_ATTRIBUTES  => 0x00000080,
    FILE_WRITE_ATTRIBUTES => 0x00000100,
    OPEN_EXISTING         => 3,

    SYNCHRONIZE          => 0x00100000,
    HEAP_ZERO_MEMORY     => 0x00000008,
    WAIT_OBJECT_0        => 0x00000000,
    WAIT_TIMEOUT         => 0x00000102,
    WAIT_FAILED          => 0xFFFFFFFF,
    INFINITE             => 0xFFFFFFFF,
    MAXIMUM_WAIT_OBJECTS => 64,
};

my $PTR_SIZE = $Config{ptrsize};
my $PTR_FMT  = $PTR_SIZE == 8 ? 'Q' : 'L';

## OVERLAPPED: ULONG_PTR Internal, ULONG_PTR InternalHigh,
## DWORD Offset, DWORD OffsetHigh, HANDLE hEvent.
my $OV_SIZE = 3 * $PTR_SIZE + 8;

my $INVALID_HANDLE_VALUE = $PTR_SIZE == 8 ? ~0 : 0xFFFFFFFF;

my %API;
my $loaded;
my $pipe_counter = 0;

## Each entry: name => [ dll, function, arg letters, return letter ].
## Win32::API letters: N = pointer-sized unsigned integer, I = 32-bit
## unsigned integer, P = pointer to a Perl string buffer, V = void.
my %API_SPEC = (
    CreateNamedPipe        => [ 'kernel32', 'CreateNamedPipeA',       'PIIIIIIN', 'N' ],
    CreateFile             => [ 'kernel32', 'CreateFileA',            'PIINIIN',  'N' ],
    ConnectNamedPipe       => [ 'kernel32', 'ConnectNamedPipe',       'NN',       'I' ],
    ReadFile               => [ 'kernel32', 'ReadFile',               'NNINN',    'I' ],
    WriteFile              => [ 'kernel32', 'WriteFile',              'NNINN',    'I' ],
    GetOverlappedResult    => [ 'kernel32', 'GetOverlappedResult',    'NNNI',     'I' ],
    CancelIoEx             => [ 'kernel32', 'CancelIoEx',             'NN',       'I' ],
    CreateEvent            => [ 'kernel32', 'CreateEventA',           'NIIN',     'N' ],
    WaitForSingleObject    => [ 'kernel32', 'WaitForSingleObject',    'NI',       'I' ],
    WaitForMultipleObjects => [ 'kernel32', 'WaitForMultipleObjects', 'IPII',     'I' ],
    CloseHandle            => [ 'kernel32', 'CloseHandle',            'N',        'I' ],
    OpenProcess            => [ 'kernel32', 'OpenProcess',            'III',      'N' ],
    GetProcessHeap         => [ 'kernel32', 'GetProcessHeap',         [],         'N' ],
    HeapAlloc              => [ 'kernel32', 'HeapAlloc',              'NIN',      'N' ],
    HeapFree               => [ 'kernel32', 'HeapFree',               'NIN',      'I' ],
    CopyToHeap             => [ 'kernel32', 'RtlMoveMemory',          'NPN',      'V' ],
);

## Perl buffers are passed to Win32::API only as inputs.  Anything the kernel
## writes lives in heap memory and is read back with unpack 'P', which copies
## an exact number of bytes from an address.

sub _load {
    return $loaded if defined $loaded;
    $loaded = 0;
    return 0 unless $^O eq 'MSWin32';
    return 0 unless eval { require Win32::API; 1 };
    for my $name ( keys %API_SPEC ) {
        my $f = Win32::API->new( @{ $API_SPEC{$name} } );
        unless ($f) {
            _debug "Win32Overlapped: can't import $API_SPEC{$name}[1]: $^E"
              if _debugging;
            %API = ();
            return 0;
        }
        $API{$name} = $f;
    }
    return $loaded = 1;
}

=pod

=head1 FUNCTIONS

=over

=item enabled

Returns true if IPC::Run should use native overlapped pipes for new harnesses.

=cut

sub enabled {
    my $on = defined $ENABLE ? $ENABLE : $ENV{IPCRUN_WIN32_OVERLAPPED};
    return 0 unless $on;
    return _load();
}

sub _loaded { $loaded && %API }

sub _api { $API{ $_[0] }->Call( @_[ 1 .. $#_ ] ) }

sub _last_error { Win32::GetLastError() }

my $HEAP;
sub _heap { $HEAP ||= _api('GetProcessHeap') }

sub _peek {
    my ( $addr, $len ) = @_;
    return '' unless $len;
    return unpack "P$len", pack $PTR_FMT, $addr;
}

sub _alloc {
    my ($size) = @_;
    my $p = _api( 'HeapAlloc', _heap(), HEAP_ZERO_MEMORY, $size );
    croak "HeapAlloc($size) failed" unless $p;
    return $p;
}

sub _free {
    my ($p) = @_;
    _api( 'HeapFree', _heap(), 0, $p ) if $p;
}

sub _is_invalid {
    my ($h) = @_;
    return !$h || $h == $INVALID_HANDLE_VALUE || $h == -1;
}

=pod

=item new_pipe

    my ( $pipe, $child_fd ) = IPC::Run::Win32Overlapped->new_pipe(
        dir     => 'r',    # parent reads ('r') or writes ('w')
        binmode => 1,      # default; 0 removes \r, as the pumpers do
    );

Creates a named pipe.  The parent's end is opened for overlapped I/O and is
owned by the returned object.  The child's end is opened for ordinary
synchronous I/O, because that is what child programs' C runtimes expect, and
is returned as a C runtime file descriptor that is not inheritable.  IPC::Run
dup2()s it onto fd 0, 1 or 2 just before CreateProcess().

=cut

sub new_pipe {
    my ( $class, %args ) = @_;
    croak "Win32 overlapped pipes are not available" unless _load();

    my $dir = $args{dir};
    croak "dir must be 'r' or 'w'" unless defined $dir && $dir =~ /^[rw]\z/;

    my $self = bless {
        DIR     => $dir,
        BINMODE => ( !defined $args{binmode} || $args{binmode} ) ? 1 : 0,
        STATE   => 'idle',                                                  ## idle, pending, eof, broken, closed
    }, $class;

    my $name = sprintf '\\\\.\\pipe\\perl-ipc-run-%d-%d-%d-%08x',
      $$, $^T, $pipe_counter++, int rand 0xFFFFFFFF;
    $self->{NAME} = $name;

    my $open_mode = ( $dir eq 'r' ? PIPE_ACCESS_INBOUND : PIPE_ACCESS_OUTBOUND ) | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE;
    my $pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

    my $h = _api(
        'CreateNamedPipe', $name, $open_mode, $pipe_mode,
        1,                                                                  ## one instance
        BUFSIZE,                                                            ## out buffer
        BUFSIZE,                                                            ## in buffer
        0,                                                                  ## default timeout
        0,                                                                  ## default security: not inheritable
    );
    croak "$^E: CreateNamedPipe($name)" if _is_invalid($h);
    $self->{HANDLE} = $h;

    eval {
        $self->{EVENT} = _api( 'CreateEvent', 0, 1, 0, 0 );                 ## manual reset
        croak "$^E: CreateEvent" if _is_invalid( $self->{EVENT} );
        $self->{OV}     = _alloc($OV_SIZE);
        $self->{BUF}    = _alloc(BUFSIZE);
        $self->{NBYTES} = _alloc(4);                                        ## DWORD for GetOverlappedResult

        ## Child end.  The attribute rights let a child query or set the pipe
        ## state (e.g. PeekNamedPipe from an msys/cygwin program).
        my $access =
          $dir eq 'r'
          ? GENERIC_WRITE | FILE_READ_ATTRIBUTES
          : GENERIC_READ | FILE_WRITE_ATTRIBUTES;
        my $ch = _api( 'CreateFile', $name, $access, 0, 0, OPEN_EXISTING, 0, 0 );
        croak "$^E: CreateFile($name)" if _is_invalid($ch);

        ## The client is connected now.  ConnectNamedPipe then reports
        ## ERROR_PIPE_CONNECTED; anything else is unexpected.
        $self->_reset_ov;
        unless ( _api( 'ConnectNamedPipe', $h, $self->{OV} ) ) {
            my $e = _last_error();
            unless ( $e == ERROR_PIPE_CONNECTED ) {
                _api( 'CloseHandle', $ch );
                local $^E = $e;
                croak "$^E: ConnectNamedPipe($name)";
            }
        }

        require Win32API::File;
        my $fd = Win32API::File::OsFHandleOpenFd( $ch, $dir eq 'r' ? O_WRONLY : O_RDONLY );
        unless ( defined $fd && $fd >= 0 ) {
            _api( 'CloseHandle', $ch );
            croak "$^E: OsFHandleOpenFd for child end of $name";
        }
        $self->{CHILD_FD} = $fd;
        1;
    } or do {
        my $err = $@;
        $self->_release;
        die $err;
    };

    _debug "Win32Overlapped: $name (parent ", ( $dir eq 'r' ? 'reads' : 'writes' ),
      ") child fd $self->{CHILD_FD}"
      if _debugging_details;

    return ( $self, $self->{CHILD_FD} );
}

sub _reset_ov {
    my ($self) = @_;
    my $ov     = pack "${PTR_FMT}${PTR_FMT}LL${PTR_FMT}", 0, 0, 0, 0, $self->{EVENT};
    _api( 'CopyToHeap', $self->{OV}, $ov, $OV_SIZE );
}

## Non-blocking (or, with $wait, blocking) GetOverlappedResult.
## Returns ( $done, $bytes, $error ).
sub _result {
    my ( $self, $wait ) = @_;
    my $ok = _api(
        'GetOverlappedResult', $self->{HANDLE}, $self->{OV},
        $self->{NBYTES},       $wait ? 1 : 0
    );
    my $e = $ok ? 0 : _last_error();
    return ( 0, 0,                                          0 ) if $e == ERROR_IO_INCOMPLETE;
    return ( 1, unpack( 'L', _peek( $self->{NBYTES}, 4 ) ), $e );
}

sub _signaled {
    my ($self) = @_;
    return _api( 'WaitForSingleObject', $self->{EVENT}, 0 ) == WAIT_OBJECT_0;
}

=pod

=item event

The event handle to wait on, or undef if no operation is outstanding.

=item is_reader

True if the parent reads from this pipe (the child's output).

=cut

sub event {
    my ($self) = @_;
    return $self->{STATE} eq 'pending' ? $self->{EVENT} : undef;
}

sub is_reader { $_[0]->{DIR} eq 'r' }

sub _start_read {
    my ($self) = @_;
    return unless $self->{STATE} eq 'idle';
    $self->_reset_ov;
    if ( _api( 'ReadFile', $self->{HANDLE}, $self->{BUF}, BUFSIZE, 0, $self->{OV} ) ) {
        $self->{STATE} = 'pending';    ## completed at once; event is set
        return;
    }
    my $e = _last_error();
    if ( $e == ERROR_IO_PENDING ) {
        $self->{STATE} = 'pending';
    }
    elsif ( $e == ERROR_BROKEN_PIPE || $e == ERROR_PIPE_NOT_CONNECTED ) {
        $self->{STATE} = 'eof';
    }
    else {
        $self->{STATE} = 'error';
        $self->{ERROR} = $e;
    }
}

=pod

=item ready

True if read() or write() would not return "not ready".  For a reader with
no read outstanding, this starts one.

=cut

sub ready {
    my ($self) = @_;
    my $state = $self->{STATE};
    if ( $self->{DIR} eq 'r' ) {
        $self->_start_read if $state eq 'idle';
        $state = $self->{STATE};
        return 1 if $state eq 'eof' || $state eq 'error';
        return $state eq 'pending' && $self->_signaled;
    }
    else {
        $self->_finish_write if $state eq 'pending' && $self->_signaled;
        $state = $self->{STATE};
        return $state eq 'idle' || $state eq 'broken';
    }
}

=pod

=item read

Returns the data from a completed read and starts the next one.  Returns ''
at EOF, and undef if no data is available yet.  Croaks on other errors.

=cut

sub read {
    my ($self) = @_;
    my $state = $self->{STATE};
    return '' if $state eq 'eof';
    if ( $state eq 'error' ) {
        local $^E = $self->{ERROR};
        croak "$^E: reading from $self->{NAME}";
    }
    $self->_start_read if $state eq 'idle';
    return undef unless $self->{STATE} eq 'pending';

    my ( $done, $n, $e ) = $self->_result(0);
    return undef unless $done;
    $self->{STATE} = 'idle';
    if ($e) {
        if ( $e == ERROR_BROKEN_PIPE || $e == ERROR_PIPE_NOT_CONNECTED ) {
            $self->{STATE} = 'eof';
            return '';
        }
        $self->{STATE} = 'error';
        $self->{ERROR} = $e;
        local $^E = $e;
        croak "$^E: reading from $self->{NAME}";
    }

    my $data = '';
    if ($n) {
        $data = _peek( $self->{BUF}, $n );
        $data =~ s/\r//g unless $self->{BINMODE};
    }
    $self->_start_read;

    _debug "Win32Overlapped: read $n bytes from $self->{NAME}"
      if _debugging_data;

    ## A zero-byte message, or a chunk that was all \r in text mode, is
    ## neither data nor EOF.
    return length $data ? $data : undef;
}

sub _finish_write {
    my ( $self, $wait ) = @_;
    return unless $self->{STATE} eq 'pending';
    my ( $done, $n, $e ) = $self->_result($wait);
    return unless $done;
    if ($e) {
        if ( $e == ERROR_BROKEN_PIPE || $e == ERROR_NO_DATA || $e == ERROR_PIPE_NOT_CONNECTED ) {
            $self->{STATE} = 'broken';
            return;
        }
        if ( $e == ERROR_OPERATION_ABORTED ) {
            $self->{STATE} = 'idle';
            return;
        }
        $self->{STATE} = 'error';
        $self->{ERROR} = $e;
        return;
    }
    if ( $n < $self->{PENDING_LEN} ) {
        ## Byte-mode pipes in wait mode normally complete the whole write, but
        ## don't lose data if one doesn't.
        $self->{PENDING_OFF} += $n;
        $self->{PENDING_LEN} -= $n;
        $self->{STATE} = 'idle';
        $self->_start_write;
        return;
    }
    $self->{STATE} = 'idle';
}

sub _start_write {
    my ($self) = @_;
    $self->_reset_ov;
    if (
        _api(
            'WriteFile',          $self->{HANDLE}, $self->{BUF} + $self->{PENDING_OFF},
            $self->{PENDING_LEN}, 0,               $self->{OV}
        )
    ) {
        $self->{STATE} = 'pending';    ## completed at once; event is set
        return 1;
    }
    my $e = _last_error();
    if ( $e == ERROR_IO_PENDING ) {
        $self->{STATE} = 'pending';
        return 1;
    }
    if ( $e == ERROR_BROKEN_PIPE || $e == ERROR_NO_DATA || $e == ERROR_PIPE_NOT_CONNECTED ) {
        $self->{STATE} = 'broken';
        return undef;
    }
    $self->{STATE} = 'error';
    $self->{ERROR} = $e;
    return undef;
}

=pod

=item write

    my $taken = $pipe->write( $data );

Takes up to one buffer of $data and starts writing it.  Returns the number of
bytes of $data taken, which the caller should then discard (under
C<use bytes>, as IPC::Run.pm does); 0 if a previous write is still in
progress; or undef if the reader has gone away (EPIPE).  Croaks on other
errors.

=cut

sub write {
    my ( $self, $data ) = @_;
    $self->_finish_write if $self->{STATE} eq 'pending';
    my $state = $self->{STATE};
    return 0     if $state eq 'pending';
    return undef if $state eq 'broken';
    if ( $state eq 'error' ) {
        local $^E = $self->{ERROR};
        croak "$^E: writing to $self->{NAME}";
    }
    return 0 unless defined $data && length $data;

    ## Count in bytes, not characters: our caller, pipe_writer() in
    ## IPC::Run.pm, runs under "use bytes" and discards as many bytes of its
    ## buffer as we return.  (Returning characters made it resend the tail of
    ## any string with multi-byte characters.)  The bytes of a string with the
    ## UTF-8 flag are its UTF-8 encoding, which is also what POSIX::write sends
    ## on Unix and WriteFile sends to run()'s temp files.  A chunk may end in
    ## the middle of a character; the next one continues from there.
    my $chunk;
    {
        use bytes;
        $chunk = substr( $data, 0, BUFSIZE );
    }
    my $taken = length $chunk;    ## bytes: $chunk has no UTF-8 flag
    $chunk =~ s/\r//g unless $self->{BINMODE};
    return $taken     unless length $chunk;

    _api( 'CopyToHeap', $self->{BUF}, $chunk, length $chunk );
    $self->{PENDING_OFF} = 0;
    $self->{PENDING_LEN} = length $chunk;
    unless ( $self->_start_write ) {
        return undef if $self->{STATE} eq 'broken';
        local $^E = $self->{ERROR};
        croak "$^E: writing to $self->{NAME}";
    }

    _debug "Win32Overlapped: writing ", length $chunk, " bytes to $self->{NAME}"
      if _debugging_data;
    return $taken;
}

=pod

=item close

Closes the parent's end.  An outstanding read is cancelled.  An outstanding
write is left to finish, because closing would discard data the child has not
read yet; it is completed later by L</linger> or L</finish>.

=cut

sub close {
    my ($self) = @_;
    return if $self->{STATE} eq 'closed';
    if ( $self->{DIR} eq 'w' && $self->{STATE} eq 'pending' ) {
        $self->{LINGER} = 1;
        _debug "Win32Overlapped: $self->{NAME} closing after pending write"
          if _debugging_details;
        return;
    }
    $self->_cancel;
    $self->_release;
}

=pod

=item lingering

True if close() was called while a write was outstanding.

=item linger

Releases the pipe if its last write has finished.  Returns true if released.

=item finish

Cancels any outstanding operation, waits for the cancellation to complete,
and releases the pipe.  Data in a lingering write that has not been read is
discarded.

=cut

sub lingering { $_[0]->{LINGER} && $_[0]->{STATE} ne 'closed' }

sub linger {
    my ($self) = @_;
    return 1 unless $self->lingering;
    $self->_finish_write if $self->_signaled;
    return 0             if $self->{STATE} eq 'pending';
    $self->_release;
    return 1;
}

sub finish {
    my ($self) = @_;
    return if $self->{STATE} eq 'closed';
    $self->_cancel;
    $self->_release;
}

sub _cancel {
    my ($self) = @_;
    return unless $self->{STATE} eq 'pending';
    unless ( _api( 'CancelIoEx', $self->{HANDLE}, $self->{OV} ) ) {
        ## ERROR_NOT_FOUND: it completed before we could cancel it.
        my $e = _last_error();
        _debug "Win32Overlapped: CancelIoEx($self->{NAME}): $e"
          if _debugging_details && $e != ERROR_NOT_FOUND;
    }
    ## The kernel owns OV and BUF until the operation completes.
    $self->_result(1);
    $self->{STATE} = 'idle';
}

sub _release {
    my ($self) = @_;
    return if $self->{STATE} eq 'closed';
    _api( 'CloseHandle', $self->{HANDLE} ) if defined $self->{HANDLE};
    _api( 'CloseHandle', $self->{EVENT} )  if defined $self->{EVENT};
    _free( $self->{$_} ) for qw( OV BUF NBYTES );
    $self->{$_}    = undef for qw( HANDLE EVENT OV BUF NBYTES );
    $self->{STATE} = 'closed';
}

sub DESTROY {
    my ($self) = @_;
    return if !$self->{STATE} || $self->{STATE} eq 'closed';
    return unless _loaded();    ## global destruction may have freed them
    local $@;
    local $^E;                  ## the Win32 calls below set $^E (GetLastError), not $!
    eval { $self->_cancel; $self->_release; };
}

=pod

=back

=head1 HARNESS INTEGRATION

These are called from IPC::Run's select loop and cleanup code.

=over

=item harness_select

    my $nfound = IPC::Run::Win32Overlapped::harness_select( $harness, $timeout );

The Win32 counterpart of the select() call in IPC::Run::_select_loop().
Reads the harness's RIN and WIN vectors and sets ROUT, WOUT and EOUT.  The
pipes are waited on with WaitForMultipleObjects(), along with the handles of
running children, so a child's exit wakes the loop at once.

Every fd in RIN and WIN must belong to an overlapped pipe.  IPC::Run never
waits on C<< <pipe >> or C<< >pipe >> handles (the caller does), and a
harness with IPC::Run::IO objects doesn't use overlapped pipes at all (see
L</Enabling>), so nothing else should appear.  Croaks if anything does.

=cut

sub _vec_any { defined $_[0] && index( unpack( 'b*', $_[0] ), '1' ) >= 0 }

sub _all_ops {
    my ($h) = @_;
    my %seen;
    return grep { $_->{OVERLAPPED} && !$seen{"$_"}++ } ( map( @{ $_->{OPS} || [] }, @{ $h->{KIDS} || [] } ), @{ $h->{PIPES} || [] } );
}

sub _kid_handle {
    my ($kid) = @_;
    return $kid->{WIN32_WAIT_HANDLE} if defined $kid->{WIN32_WAIT_HANDLE};
    my $h = _api( 'OpenProcess', SYNCHRONIZE, 0, $kid->{PID} );
    return undef if _is_invalid($h);
    return $kid->{WIN32_WAIT_HANDLE} = $h;
}

sub _wait_any {
    my ( $handles, $ms ) = @_;
    my @h = @$handles;
    if ( @h > MAXIMUM_WAIT_OBJECTS ) {
        ## Rare: more than 64 things to wait on.  Wait on the first 64 for a
        ## short while; the caller polls everything afterwards anyway.
        splice @h, MAXIMUM_WAIT_OBJECTS;
        $ms = 10 if $ms == INFINITE || $ms > 10;
    }
    my $array = pack "${PTR_FMT}*", @h;
    my $r     = _api( 'WaitForMultipleObjects', scalar @h, $array, 0, $ms );
    croak "$^E: WaitForMultipleObjects" if $r == WAIT_FAILED;
    return $r;
}

sub harness_select {
    my ( $h, $timeout ) = @_;

    my $rin = defined $h->{RIN} ? $h->{RIN} : '';
    my $win = defined $h->{WIN} ? $h->{WIN} : '';
    my ( $other_rin, $other_win ) = ( $rin, $win );    ## must end up empty

    my ( @native, @ready, @objs );
    for my $op ( _all_ops($h) ) {
        my $p = $op->{OVERLAPPED};
        if ( $p->lingering ) {
            next if $p->linger;
            push @objs, $p->{EVENT};
            next;
        }
        my $fd = $op->{FD};
        next unless defined $fd;
        vec( $other_rin, $fd, 1 ) = 0;
        vec( $other_win, $fd, 1 ) = 0;
        my $want = vec( $p->is_reader ? $rin : $win, $fd, 1 );
        if ( $want && $p->ready ) {
            push @ready, $op;
            next;
        }
        push @native, $op if $want;
        ## A paused input pipe may still have a write outstanding; wake up
        ## when it finishes so the loop can feed it more.
        my $ev = $p->event;
        push @objs, $ev if defined $ev;
    }

    my @kids = grep { defined $_->{PID} && !defined $_->{RESULT} } @{ $h->{KIDS} || [] };
    my %kid_by_handle;
    for my $kid (@kids) {
        my $kh = _kid_handle($kid);
        next unless defined $kh;
        push @objs, $kh;
        $kid_by_handle{$kh} = $kid;
    }

    croak "IPC::Run::Win32Overlapped: harness waits on fds that are not overlapped pipes"
      if _vec_any($other_rin) || _vec_any($other_win) || _vec_any( $h->{EIN} );

    my $ms;
    if (@ready) {
        $ms = 0;
    }
    elsif ( !defined $timeout ) {
        $ms = INFINITE;
    }
    else {
        $ms = $timeout <= 0 ? 0 : int( $timeout * 1000 + 0.999 );
        $ms = INFINITE - 1 if $ms >= INFINITE;
    }
    if (@objs) {
        _debug "Win32Overlapped: waiting on ", scalar @objs, " handles for ",
          $ms == INFINITE ? 'ever' : "${ms}ms"
          if _debugging_details;
        _wait_any( \@objs, $ms );
    }
    elsif ($ms) {
        ## Nothing to wait on (all children reaped, all pipes paused).
        Time::HiRes::sleep( $ms == INFINITE ? 0.01 : $ms / 1000 );
    }

    ## Reap children whose handles are signaled, so a finished child does not
    ## keep the wait returning at once while its pipes drain.
    for my $kh ( keys %kid_by_handle ) {
        next unless _api( 'WaitForSingleObject', $kh, 0 ) == WAIT_OBJECT_0;
        IPC::Run::_waitpid( $kid_by_handle{$kh}, 1 );
    }

    my ( $rout, $wout, $eout ) = ( '', '', '' );
    my $nfound = 0;

    for my $op ( @ready, @native ) {
        my $p = $op->{OVERLAPPED};
        next unless $p->ready;
        vec( $p->is_reader ? $rout : $wout, $op->{FD}, 1 ) = 1;
        ++$nfound;
    }

    ( $h->{ROUT}, $h->{WOUT}, $h->{EOUT} ) = ( $rout, $wout, $eout );
    return $nfound;
}

=pod

=item harness_drain

Called from IPC::Run::_cleanup() after the pipes are closed and before the
children are reaped.  An input pipe whose last write was still in flight when
it was closed stays open until that write finishes, and the child sees EOF
only then.  So reaping first could wait forever on a child that is waiting
for EOF.  This waits until every such write has finished, which happens when
the child reads the data or exits.

=cut

sub harness_drain {
    my ($h) = @_;
    return unless _loaded();
    while (1) {
        my @lingering = grep { $_->{OVERLAPPED}->lingering } _all_ops($h);
        $_->{OVERLAPPED}->linger for @lingering;
        @lingering = grep { $_->{OVERLAPPED}->lingering } @lingering;
        return unless @lingering;

        ## Reap without blocking, so a child that has exited stops counting.
        my @kids = grep { defined $_->{PID} && !defined $_->{RESULT} } @{ $h->{KIDS} || [] };
        IPC::Run::_waitpid( $_, 1 ) for @kids;
        @kids = grep { !defined $_->{RESULT} } @kids;
        my @kid_handles = grep defined, map { _kid_handle($_) } @kids;

        unless (@kid_handles) {
            ## No child left to read the data.  A grandchild may still hold
            ## the pipe; on Unix the parent would not wait for it either.
            _debug "Win32Overlapped: children gone, cancelling ", scalar @lingering,
              " pending writes"
              if _debugging_details;
            $_->{OVERLAPPED}->finish for @lingering;
            return;
        }

        _debug "Win32Overlapped: draining ", scalar @lingering, " pending writes"
          if _debugging_details;
        _wait_any( [ ( map { $_->{OVERLAPPED}{EVENT} } @lingering ), @kid_handles ], INFINITE );
    }
}

=item harness_cleanup

Called from IPC::Run::_cleanup() after the children have been reaped.
Releases anything still open and closes the process handles that
harness_select() opened.

=cut

sub harness_cleanup {
    my ($h) = @_;
    return unless _loaded();
    for my $op ( _all_ops($h) ) {
        $op->{OVERLAPPED}->finish if $op->{OVERLAPPED}->lingering;
    }
    for my $kid ( @{ $h->{KIDS} || [] } ) {
        next unless defined $kid->{WIN32_WAIT_HANDLE};
        _api( 'CloseHandle', $kid->{WIN32_WAIT_HANDLE} );
        delete $kid->{WIN32_WAIT_HANDLE};
    }
}

=pod

=back

=head1 AUTHOR

Contributed to IPC::Run.  Same license as IPC::Run.

=cut

1;
