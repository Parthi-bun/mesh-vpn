// Extra lemmas on the published WireGuard theory, with its original
// events, key generation, network, and reveal rules left unchanged.

// For the bootstrap the PSK need not be secret. The static keys must
// still be private while the nodes authenticate one another.
lemma bootstrap_authentication:
    "All a b x y p k #i.
        RConfirm(<a,b,x,y,p,k>) @ i
        & not (Ex #r. Reveal_AK(a) @ r & r < i)
        & not (Ex #r. Reveal_AK(b) @ r & r < i)
    ==> (Ex #j #l. RKeys(<a,b,x,y,p,k>) @ j &
                   IKeys(<a,b,x,y,p,k>) @ l & j < l & l < i)"

// With a secret PSK, no condition on classical key reveals is needed.
lemma protected_session:
    "All a b x y p k #i.
        IKeys(<a,b,x,y,p,k>) @ i
        & not (Ex #r. Reveal_PSK(p) @ r)
    ==> (Ex #j. RKeys(<a,b,x,y,p,k>) @ j & j < i)
        & not (Ex #l. K(k) @ l)"

lemma protected_confirmation:
    "All a b x y p k #i.
        RConfirm(<a,b,x,y,p,k>) @ i
        & not (Ex #r. Reveal_PSK(p) @ r)
    ==> (Ex #j. IKeys(<a,b,x,y,p,k>) @ j & j < i)
        & not (Ex #l. K(k) @ l)"

// A completed session stays private even when the static keys and
// the PSK are disclosed later, provided the ephemeral keys are erased.
lemma wireguard_forward_secrecy:
    "All a b x y p k #i #j.
        IKeys(<a,b,x,y,p,k>) @ i & RKeys(<a,b,x,y,p,k>) @ j
        & not (Ex #r. Reveal_EphK(x) @ r)
        & not (Ex #r. Reveal_EphK(y) @ r)
    ==> not (Ex #l. K(k) @ l)"

// Witness that the published rules allow all four classical private
// keys to be disclosed after confirmation while keeping the PSK secret.
lemma classical_disclosure:
    exists-trace
    "Ex a b x y p k #i #j #r #s #u #v.
        IKeys(<a,b,x,y,p,k>) @ i & RConfirm(<a,b,x,y,p,k>) @ j
        & not (a=b) & i < j
        & Reveal_AK(a) @ r & Reveal_AK(b) @ s
        & Reveal_EphK(x) @ u & Reveal_EphK(y) @ v
        & j < r & j < s & j < u & j < v
        & not (Ex #l. Reveal_PSK(p) @ l)"
