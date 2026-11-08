function attachCmd(req, res, next) {
  req.cmd = req.query.q;
  next();
}
module.exports = { attachCmd };
