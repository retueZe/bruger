// a page restored by the Back button can be signed out, or have a used challenge
addEventListener('pageshow', event => {
    if (event.persisted) location.reload()
})

const formToSubmit = document.querySelector('form[data-submit-on-load]')
if (formToSubmit) {
    history.replaceState(null, '', '/account') // so that Back doesn't submit a used link
    formToSubmit.submit()
}
