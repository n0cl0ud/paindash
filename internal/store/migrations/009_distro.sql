-- The distribution of an image ("debian 11.7", '' without one), and whether it
-- had reached its end of life when the image was last matched: no fix will
-- come for its packages.
ALTER TABLE images
    ADD COLUMN distro     text    NOT NULL DEFAULT '',
    ADD COLUMN distro_eol boolean NOT NULL DEFAULT false;
