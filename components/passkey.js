{
    const decode = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
    const encode = buffer => btoa(String.fromCharCode(...new Uint8Array(buffer)))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '')

    const ceremonies = {
        async get(data) {
            const credential = await navigator.credentials.get({
                publicKey: {
                    challenge: decode(data.challenge),
                    rpId: data.rpId,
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
                    excludeCredentials: data.excludeCredentials.split(',').filter(Boolean).map(id => ({ type: 'public-key', id: decode(id) })),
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
    }

    const errorMessages = {
        NotAllowedError: 'The passkey request was cancelled or timed out.',
        InvalidStateError: 'This device already has a passkey for this account. Sign in instead.',
    }
    const errorMessage = error => errorMessages[error?.name] ?? 'Your passkey could not be used. Please try again.'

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

    document.addEventListener('click', async event => {
        const button = event.target.closest('button[data-passkey]')
        if (!button) return
        const form = button.form
        const error = form.querySelector('.form-error')
        error.textContent = ''
        if (!window.PublicKeyCredential) {
            error.textContent = "This browser doesn't support passkeys."
            return
        }

        button.disabled = true
        try {
            const fields = await ceremonies[button.dataset.passkey](button.dataset)
            for (const [name, value] of Object.entries(fields)) setField(form, name, value)
        } catch (e) {
            error.textContent = errorMessage(e)
            return
        } finally {
            button.disabled = false
        }
        htmx.trigger(form, 'passkey')
    })
}
