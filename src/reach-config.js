'use strict';
module.exports = {
  prefix: 'zovoPreCommitHooks',
  triesKey: 'zovoPreCommitHooks.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditPreCommitHooks', title: 'Audit Git hook config', command: 'zovoPreCommitHooks.auditPreCommitHooks' },
    { id: 'diffPreCommitHooks', title: 'Compare two Git hook configs', command: 'zovoPreCommitHooks.diffPreCommitHooks' },
    { id: 'exportPreCommitInventory', title: 'Export Git hook config report', command: 'zovoPreCommitHooks.exportPreCommitInventory' },
  ],
};
