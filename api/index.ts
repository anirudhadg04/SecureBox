/**
 * Vercel serverless entry: the Express app handles every /api/* request (vercel.json rewrites
 * them here). Static files are served by Vercel's CDN from dist/.
 */
import { createApp } from '../server/app.js';

export default createApp();
