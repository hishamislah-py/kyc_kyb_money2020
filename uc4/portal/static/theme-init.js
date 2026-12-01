/* Green & Mint head snippet, as a file: the portal's Content-Security-Policy
   allows no inline script. Loaded in <head> before the stylesheets, without
   defer, so the first paint is already in the chosen theme: the stored
   choice, else dark. */
(function () {
  var light = false;
  try { light = localStorage.getItem('ds-theme') === 'light'; } catch (e) {}
  document.documentElement.setAttribute('data-theme', light ? 'light' : 'dark');
})();
