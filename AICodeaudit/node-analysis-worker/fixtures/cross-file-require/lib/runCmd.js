'use strict';

const { exec } = require('child_process');

function runCmd(cmd) {
  exec(cmd);
}

module.exports = { runCmd };
