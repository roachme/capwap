# What each state means
- `Start`: a pseudo-state before initialization. The WTP starts its single
           state machine here. The AC starts its Discovery and Listener threads.
- `Idle`: the initial resting state. The WTP is ready to discover an AC or
          start DTLS with a configured one. The AC’s Listener goes straight on
          to DTLS Setup.
- `Discovery`: the WTP sends Discovery Requests and collects responses to
               choose an AC. The AC’s Discovery thread answers each request and
               then returns to Idle.
- `Sulking (WTP only)`: a penalty box after repeated failures. The WTP ignores
all messages for the SilentInterval, which limits denial-of-service exposure.
- `DTLS Setup`: the DTLS handshake is in progress. The WTP starts it and the AC
listens for it, both under the WaitDTLS timer.
- `Authorize`: the handshake has received the peer’s identity, and CAPWAP
checks it (certificate or PSK). The WTP checks the AC and the AC checks the WTP.
- `DTLS Connect`: the peer was authorized and the handshake is completing.
- `Join`: the WTP sends a Join Request and the AC replies. The AC uses the
WaitJoin timer.
- `Image Data`: a firmware download, used only when the Join Response names an
image the WTP doesn’t have.
- `Configure`: the WTP sends its configuration in a Configuration Status
Request, and the AC answers with the settings to apply.
- `Data Check`: the Change State Event exchange, then a data channel keep-alive
that links the control and data channels.
- `Run`: normal operation. This covers echo keep-alives, configuration updates,
WTP events, station configuration and data transfer.
- `Reset`: an orderly shutdown of the CAPWAP session, through a Reset Request,
a failed configuration, or the end of an image download.
- `DTLS Teardown`: the DTLS session is closed and its resources freed, under
the DTLSSessionDelete timer.
- `Dead (AC only)`: the AC’s per-WTP service thread has ended. This is the
AC’s actual end state


# What each transition means
Label	Transition	Meaning
0	Start → Idle	Device initialization finished
1	Idle → Discovery	WTP sends its first Discovery Request. AC’s Discovery thread receives one
#	Discovery → Discovery	WTP: DiscoveryInterval expired, retry
2	Discovery → Idle	AC only: Discovery Response sent
!	Discovery → Sulking	WTP: MaxDiscoveries reached
@	Sulking → Idle	WTP: SilentInterval expired, restart discovery
&	Sulking → Sulking	WTP: ignore all traffic while silent
3	Idle → DTLS Setup	WTP: pre-configured AC, skips discovery. AC: Listener starts listening
%	Discovery → DTLS Setup	WTP: AC chosen, DTLS starts
$	DTLS Setup → Idle	WTP: handshake failed or WaitDTLS expired
*	DTLS Setup → Sulking	WTP: too many failed DTLS attempts
4	DTLS Setup → DTLS Setup	AC: handshake failed, Listener listens again
5	DTLS Setup → Authorize	Peer identity received
6	Authorize → DTLS Setup	AC: session handed to a Service thread, Listener listens again
a	Authorize → DTLS Connect	Peer authorized
b	Authorize → DTLS Teardown	Peer rejected, or WaitDTLS expired
c	DTLS Connect → DTLS Teardown	Handshake aborted or failed
d	DTLS Connect → Join	DTLS session established
e	Join → DTLS Teardown	Join error, WaitJoin expired, or DTLS error
f	Join → Image Data	Firmware image must be downloaded
g	Join → Configure	Image is current, configuration exchange starts
h	Configure → Reset	Configuration error, or a reset is needed to apply it
i	Configure → DTLS Teardown	DTLS error during configuration
j	Image Data → Image Data	Download continues (chunks, echoes)
k	Image Data → Reset	Download finished or failed
l	Image Data → DTLS Teardown	DTLS error during download
m	Configure → Data Check	Configuration confirmed (Change State Event)
n	Data Check → DTLS Teardown	No response, retransmits exhausted, or DataCheckTimer expired
o	Data Check → Run	Data channel linked (keep-alive exchanged)
p	Run → DTLS Teardown	DTLS error, retransmits exhausted, or echo timeout
q	Run → Run	Normal operation
r	Run → Reset	Reset Request sent (AC) or received (WTP)
s	Reset → DTLS Teardown	Reset finished
t	DTLS Teardown → Idle	WTP only: session cleaned up
u	DTLS Teardown → Sulking	WTP only: too many failed attempts
w	DTLS Teardown → Dead	AC only: session cleaned up, service thread ends
