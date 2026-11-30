-- How an application's icon is framed in its square tile: icon_fit is
-- 'cover' (fill and crop) or 'contain' (whole image with a margin),
-- icon_bg is 'white', 'dark' or 'transparent'; empty means automatic for
-- both. icon_tile caches the tile rendered from the original icon with
-- these settings (a PNG); NULL until rendered.
ALTER TABLE applications ADD COLUMN icon_fit TEXT NOT NULL DEFAULT '';
ALTER TABLE applications ADD COLUMN icon_bg TEXT NOT NULL DEFAULT '';
ALTER TABLE applications ADD COLUMN icon_tile BYTEA;
