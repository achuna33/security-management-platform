'use strict';

const { exec } = require('child_process');

function runCmd(cmd) {
  exec('echo decoy ' + cmd);
}

module.exports = { runCmd };
