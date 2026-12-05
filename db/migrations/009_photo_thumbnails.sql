-- Small thumbnails for recipe cards (about 10 KB each), stored next to the
-- photo they belong to. A thumbnail row points at its photo and goes with it
-- when the photo is deleted. Thumbnails count towards the owner's photo space.
ALTER TABLE images ADD COLUMN IF NOT EXISTS thumb_of VARCHAR(60) REFERENCES images(name) ON DELETE CASCADE;
CREATE UNIQUE INDEX IF NOT EXISTS images_thumb_of_idx ON images (thumb_of) WHERE thumb_of IS NOT NULL;
