// Local stdio entry point: no generated CLI bundle or Python worker required.
import {resolve} from 'node:path';
import {consoleRequest, consoleReason} from '../portable/device.mjs';
import {document} from './console.mjs';
import {start} from './portable.mjs';

process.umask(0o077);
const name = process.env.MUNINN_NAME;
await start(request=>consoleRequest(name,request), consoleReason,
  ()=>document(resolve(import.meta.dirname,'..')));
