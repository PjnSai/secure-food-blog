// One-time messages shown after a redirect ("Recipe saved").
// Only fixed messages written in the code are stored, never user input.
export function setFlash(req, type, text, extra = {}) {
  req.session.flash = { type, text, ...extra };
}

export function flash(req, res, next) {
  res.locals.flash = req.session?.flash ?? null;
  if (req.session?.flash) delete req.session.flash;
  next();
}
