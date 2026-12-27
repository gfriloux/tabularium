import { defineCollection } from 'astro:content';
import { glob } from 'astro/loaders';
import { z } from 'astro/zod';

// Written by scripts/sync.mjs: src/content/docs/<locale>/<section>/<slug>.md
export const collections = {
  docs: defineCollection({
    loader: glob({ pattern: '*/*/*.md', base: './src/content/docs' }),
    schema: z.object({
      section: z.enum(['start', 'guides', 'reference', 'project']),
      order: z.number().int(),
      title: z.string(),
      time: z.string().nullable(),
      needs: z.string().nullable(),
      fallback: z.boolean(),
      editUrl: z.string().url(),
    }),
  }),
};
