{
    const decode = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
    const encode = buffer => btoa(String.fromCharCode(...new Uint8Array(buffer)))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '')

    const descriptors = ids => (ids ?? '').split(',').filter(Boolean).map(id => ({ type: 'public-key', id: decode(id) }))

    const ceremonies = {
        async get(data, options) {
            const credential = await navigator.credentials.get({
                ...options,
                publicKey: {
                    challenge: decode(data.challenge),
                    rpId: data.rpId,
                    allowCredentials: descriptors(data.allowCredentials),
                    userVerification: 'required',
                },
            })
            const response = credential.response
            return {
                credential_id: encode(credential.rawId),
                client_data_json: encode(response.clientDataJSON),
                authenticator_data: encode(response.authenticatorData),
                signature: encode(response.signature),
                user_handle: response.userHandle ? encode(response.userHandle) : '',
            }
        },
        async create(data) {
            const credential = await navigator.credentials.create({
                publicKey: {
                    challenge: decode(data.challenge),
                    rp: { id: data.rpId, name: data.rpName },
                    user: { id: decode(data.userId), name: data.userName, displayName: data.userName },
                    pubKeyCredParams: data.algorithms.split(',').map(alg => ({ type: 'public-key', alg: Number(alg) })),
                    excludeCredentials: descriptors(data.excludeCredentials),
                    authenticatorSelection: {
                        residentKey: 'required',
                        requireResidentKey: true,
                        userVerification: 'required',
                    },
                    attestation: 'none',
                },
            })
            const response = credential.response
            const publicKey = response.getPublicKey()
            return {
                credential_id: encode(credential.rawId),
                client_data_json: encode(response.clientDataJSON),
                authenticator_data: encode(response.getAuthenticatorData()),
                public_key: publicKey ? encode(publicKey) : '',
                public_key_algorithm: String(response.getPublicKeyAlgorithm()),
            }
        },
        confirm: data => ceremonies.get(data),
        async add(data) {
            const assertion = await ceremonies.get(data)
            const passkey = await ceremonies.create(data)
            return { ...assertion, ...Object.fromEntries(Object.entries(passkey).map(([name, value]) => ['new_' + name, value])) }
        },
    }

    const errorMessages = {
        get: {
            NotAllowedError: "No passkey was used. If you don't have one on this device, create one with your email.",
        },
        create: {
            NotAllowedError: 'The passkey request was cancelled or timed out.',
            InvalidStateError: 'This device already has a passkey for this account. Sign in instead.',
        },
        confirm: {
            NotAllowedError: 'Nothing was changed. The passkey request was cancelled or timed out.',
        },
        add: {
            NotAllowedError: 'Nothing was added. The passkey request was cancelled or timed out.',
            InvalidStateError: 'This device already has a passkey for this account.',
        },
    }
    const errorMessage = (ceremony, error) => errorMessages[ceremony][error?.name] ?? 'Your passkey could not be used. Please try again.'

    const setField = (form, name, value) => {
        let input = form.elements.namedItem(name)
        if (!input) {
            input = document.createElement('input')
            input.type = 'hidden'
            input.name = name
            form.append(input)
        }
        input.value = value
    }

    const submit = (form, fields) => {
        for (const [name, value] of Object.entries(fields)) setField(form, name, value)
        htmx.trigger(form, 'passkey')
    }

    const offerAutofill = async signal => {
        const button = document.querySelector('button[data-passkey="get"]')
        if (!button || button.disabled || !document.querySelector('input[autocomplete~="webauthn"]')) return
        let fields
        try {
            if (!await window.PublicKeyCredential?.isConditionalMediationAvailable?.()) return
            if (signal.aborted) return
            fields = await ceremonies.get(button.dataset, { mediation: 'conditional', signal })
        } catch {
            return
        }
        submit(button.form, fields)
    }

    let autofill = { controller: new AbortController(), ended: Promise.resolve() }
    const stopAutofill = () => {
        autofill.controller.abort()
        return autofill.ended
    }
    const startAutofill = () => {
        const stopped = stopAutofill()
        const controller = new AbortController()
        autofill = { controller, ended: stopped.then(() => offerAutofill(controller.signal)) }
    }

    document.addEventListener('click', async event => {
        const button = event.target.closest('button[data-passkey]')
        if (!button) return
        event.preventDefault()
        const form = button.form
        if (!form.reportValidity()) return
        const error = form.querySelector('.form-error')
        error.textContent = ''
        if (!window.PublicKeyCredential) {
            error.textContent = "This browser doesn't support passkeys."
            return
        }

        button.disabled = true
        let fields
        try {
            await stopAutofill()
            fields = await ceremonies[button.dataset.passkey](button.dataset)
        } catch (e) {
            error.textContent = errorMessage(button.dataset.passkey, e)
        } finally {
            button.disabled = false
        }
        if (fields) submit(form, fields)
        else startAutofill()
    })

    document.addEventListener('htmx:afterRequest', startAutofill)

    document.addEventListener('unknown-passkey', event => {
        const { rpId } = event.target.querySelector('button[data-passkey]').dataset
        window.PublicKeyCredential?.signalUnknownCredential?.({ rpId, credentialId: event.detail.credentialId }).catch(() => {})
    })

    const signalAccepted = ({ rpId, userId, name, credentialIds }) => {
        window.PublicKeyCredential?.signalAllAcceptedCredentials?.({ rpId, userId, allAcceptedCredentialIds: credentialIds }).catch(() => {})
        window.PublicKeyCredential?.signalCurrentUserDetails?.({ rpId, userId, name, displayName: name }).catch(() => {})
    }

    document.addEventListener('accepted-passkeys', event => signalAccepted(event.detail))

    const accepted = document.querySelector('[data-accepted-passkeys]')
    if (accepted) signalAccepted(JSON.parse(accepted.dataset.acceptedPasskeys))

    startAutofill()
}
