{
    const showError = event => {
        const error = event.detail.elt.closest('form')?.querySelector('.form-error')
        if (!error) return
        error.textContent = event.detail.xhr?.status === 429
            ? 'Too many attempts. Wait a minute and try again.'
            : 'Something went wrong. Please try again.'
    }

    document.addEventListener('htmx:responseError', showError)
    document.addEventListener('htmx:sendError', showError)
}
