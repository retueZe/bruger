{
    const showError = event => {
        const error = event.detail.elt.closest('form')?.querySelector('.form-error')
        if (error) error.textContent = 'Something went wrong. Please try again.'
    }

    document.addEventListener('htmx:responseError', showError)
    document.addEventListener('htmx:sendError', showError)
}
