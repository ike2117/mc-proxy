//! Faces of Java players, from the skins at Mojang. Off unless asked for, because it tells Mojang
//! who is looked at. Names are what clients claim, and so are the faces.
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use lru::LruCache;
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use std::{
    io::Cursor,
    num::NonZeroUsize,
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, watch},
    time::{sleep, timeout},
};

/// The pixels, by row.
pub type Face = [[[u8; 3]; 8]; 8];
const MAX_CACHED: NonZeroUsize = match NonZeroUsize::new(256) {
    Some(n) => n,
    None => NonZeroUsize::MIN,
};
const MAX_JSON: usize = 16 * 1024;
const MAX_PNG: usize = 64 * 1024;
/// How long a player must stay selected, so that scrolling past asks for nobody.
const SETTLE: Duration = Duration::from_millis(400);
/// How long a failure lasts.
const RETRY: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
struct Account {
    id: String,
}
#[derive(Deserialize)]
struct Profile {
    properties: Vec<Property>,
}
#[derive(Deserialize)]
struct Property {
    name: String,
    value: String,
}
#[derive(Deserialize)]
struct Property64 {
    textures: Textures,
}
#[derive(Deserialize)]
struct Textures {
    #[serde(rename = "SKIN")]
    skin: Option<Skin>,
}
#[derive(Deserialize)]
struct Skin {
    url: String,
}

/// Gets a body of limited size. None if there is nothing by that name.
async fn get(client: &Client, url: &str, max: usize) -> Result<Option<Vec<u8>>> {
    let mut reply = client.get(url).send().await?;
    if matches!(
        reply.status(),
        StatusCode::NOT_FOUND | StatusCode::NO_CONTENT
    ) {
        return Ok(None);
    }
    ensure!(reply.status() == StatusCode::OK, "{}", reply.status());
    let mut body = Vec::new();
    while let Some(chunk) = reply.chunk().await? {
        ensure!(body.len() + chunk.len() <= max, "reply too large");
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}
fn valid_name(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    (3..=16).contains(&name.len()) && name.bytes().all(plain)
}
/// The address of the skin that a profile names. Nothing but the texture server will do.
fn skin_url(profile: &[u8]) -> Result<Option<String>> {
    let profile: Profile = serde_json::from_slice(profile)?;
    let property = profile.properties.iter().find(|p| p.name == "textures");
    let Some(property) = property else {
        return Ok(None);
    };
    let value: Property64 = serde_json::from_slice(&STANDARD.decode(&property.value)?)?;
    let Some(skin) = value.textures.skin else {
        return Ok(None);
    };
    let path = skin.url.split_once("://").map(|(_, rest)| rest);
    let hash = path.and_then(|p| p.strip_prefix("textures.minecraft.net/texture/"));
    let hash = hash.context("unexpected skin address")?;
    let hex = hash.bytes().all(|b| b.is_ascii_hexdigit());
    ensure!(hex && (1..=64).contains(&hash.len()), "bad skin address");
    let url = format!("https://textures.minecraft.net/texture/{hash}");
    Ok(Some(url))
}
/// The skin as RGBA, 64 pixels wide, and its height.
fn pixels(png: &[u8]) -> Result<(Vec<[u8; 4]>, usize)> {
    let limits = png::Limits { bytes: 1 << 20 };
    let mut decoder = png::Decoder::new_with_limits(Cursor::new(png), limits);
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder.read_info()?;
    let size = reader.info().size();
    ensure!(matches!(size, (64, 32 | 64)), "unexpected skin size");
    let mut data = vec![0; reader.output_buffer_size().context("size")?];
    let frame = reader.next_frame(&mut data)?;
    data.truncate(frame.buffer_size());
    let pixel = |p: &[u8]| match *p {
        [v] => [v, v, v, 255],
        [v, a] => [v, v, v, a],
        [r, g, b] => [r, g, b, 255],
        [r, g, b, a] => [r, g, b, a],
        _ => [0; 4],
    };
    let samples = frame.color_type.samples();
    let pixels: Vec<_> = data.chunks_exact(samples).map(pixel).collect();
    let height = size.1 as usize;
    ensure!(pixels.len() == 64 * height, "incomplete skin");
    Ok((pixels, height))
}
/// The face with the hat over it.
fn face(png: &[u8]) -> Result<Face> {
    let (pixels, height) = pixels(png)?;
    let at = |x: usize, y: usize| pixels[y * 64 + x];
    // Old skins may have a solid color where the hat would be. The game then shows none.
    let clear = (0..32).any(|y| (32..64).any(|x| at(x, y)[3] < 128));
    let hat = height == 64 || clear;
    let mut face = Face::default();
    for (y, row) in face.iter_mut().enumerate() {
        for (x, out) in row.iter_mut().enumerate() {
            let (base, over) = (at(8 + x, 8 + y), at(40 + x, 8 + y));
            let alpha = if hat { u32::from(over[3]) } else { 0 };
            for (i, out) in out.iter_mut().enumerate() {
                let mix = u32::from(over[i]) * alpha + u32::from(base[i]) * (255 - alpha);
                *out = (mix / 255) as u8;
            }
        }
    }
    Ok(face)
}
async fn fetch(client: &Client, name: &str) -> Result<Option<Face>> {
    ensure!(valid_name(name), "not a name");
    let url = format!("https://api.mojang.com/users/profiles/minecraft/{name}");
    let Some(body) = get(client, &url, MAX_JSON).await? else {
        return Ok(None);
    };
    let Account { id } = serde_json::from_slice(&body)?;
    let hex = id.bytes().all(|b| b.is_ascii_hexdigit());
    ensure!(hex && id.len() == 32, "bad profile ID");
    let url = format!("https://sessionserver.mojang.com/session/minecraft/profile/{id}");
    let Some(body) = get(client, &url, MAX_JSON).await? else {
        return Ok(None);
    };
    let Some(url) = skin_url(&body)? else {
        return Ok(None);
    };
    let body = get(client, &url, MAX_PNG).await?;
    body.map(|png| face(&png)).transpose()
}

enum Known {
    /// None if the account does not exist or has no skin of its own.
    Face(Option<Box<Face>>),
    Failed(Instant),
}
pub type Found = (String, Result<Option<Box<Face>>>);
/// What is known, and who to ask for next.
pub struct Faces {
    cache: LruCache<String, Known>,
    wanted: watch::Sender<Option<String>>,
    failed: bool,
}
impl Faces {
    /// Starts the task that asks Mojang, for one player at a time.
    pub fn start() -> Result<(Self, mpsc::Receiver<Found>)> {
        let client = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()?;
        let (wanted, mut next) = watch::channel(None::<String>);
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            while next.changed().await.is_ok() {
                while let Ok(Ok(())) = timeout(SETTLE, next.changed()).await {}
                let Some(name) = next.borrow_and_update().clone() else {
                    continue;
                };
                let found = fetch(&client, &name).await;
                if tx
                    .send((name, found.map(|f| f.map(Box::new))))
                    .await
                    .is_err()
                {
                    return;
                }
                // Stays far below the rate that Mojang allows.
                sleep(SETTLE).await;
            }
        });
        let cache = LruCache::new(MAX_CACHED);
        let faces = Self {
            cache,
            wanted,
            failed: false,
        };
        Ok((faces, rx))
    }
    /// Notes an answer. Returns what to tell the user, which is only the first failure.
    pub fn found(&mut self, (name, found): Found) -> Option<String> {
        let (known, error) = match found {
            Ok(face) => (Known::Face(face), None),
            Err(e) => (
                Known::Failed(Instant::now()),
                Some(format!("no faces: {e:#}")),
            ),
        };
        let first = error.is_some() && !self.failed;
        self.failed |= first;
        self.cache.put(name.to_ascii_lowercase(), known);
        // Otherwise, a failure would count as still wanted.
        let same = |w: &mut Option<String>| *w == Some(name);
        self.wanted.send_if_modified(|w| {
            if same(w) {
                *w = None;
            }
            false
        });
        error.filter(|_| first)
    }
    /// Asks for the face of the selected player, unless it is known. Call when that may change.
    pub fn select(&mut self, name: Option<&str>) {
        let name = name.filter(|name| valid_name(name));
        let missing = name.filter(|name| match self.cache.get(&name.to_ascii_lowercase()) {
            Some(Known::Face(_)) => false,
            Some(Known::Failed(at)) => at.elapsed() >= RETRY,
            None => true,
        });
        self.wanted.send_if_modified(|wanted| {
            let changed = wanted.as_deref() != missing;
            if changed {
                *wanted = missing.map(Into::into);
            }
            changed
        });
    }
    pub fn known(&self, name: &str) -> Option<&Face> {
        match self.cache.peek(&name.to_ascii_lowercase())? {
            Known::Face(face) => face.as_deref(),
            Known::Failed(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(height: u32, color: png::ColorType, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut encoder = png::Encoder::new(&mut out, 64, height);
        encoder.set_color(color);
        if color == png::ColorType::Indexed {
            encoder.set_palette(vec![200, 100, 50, 0, 0, 0, 10, 20, 30]);
            encoder.set_trns(vec![255, 0, 255]);
        }
        encoder.write_header()?.write_image_data(data)?;
        Ok(out)
    }
    #[test]
    fn a_palette_skin_gets_its_hat() -> Result<()> {
        for height in [32, 64] {
            let mut data = vec![0; 64 * height];
            for y in 0..32 {
                data[y * 64 + 32..y * 64 + 64].fill(1);
            }
            data[8 * 64 + 40] = 2;
            let face = face(&encode(height as u32, png::ColorType::Indexed, &data)?)?;
            assert_eq!(face[0][0], [10, 20, 30]);
            assert_eq!((face[0][1], face[7][7]), ([200, 100, 50], [200, 100, 50]));
        }
        Ok(())
    }
    #[test]
    fn a_solid_hat_of_an_old_skin_is_none() -> Result<()> {
        let mut data = vec![7; 64 * 32 * 3];
        for y in 0..32 {
            data[(y * 64 + 32) * 3..(y * 64 + 64) * 3].fill(0);
        }
        let face = face(&encode(32, png::ColorType::Rgb, &data)?)?;
        assert_eq!(face[3][3], [7; 3]);
        Ok(())
    }
    #[test]
    fn translucent_hats_mix_and_odd_files_fail() -> Result<()> {
        let mut data = [100, 100, 100, 255].repeat(64 * 64);
        data[(8 * 64 + 40) * 4..][..4].copy_from_slice(&[200, 0, 100, 128]);
        data[3] = 0;
        let png = encode(64, png::ColorType::Rgba, &data)?;
        assert_eq!(face(&png)?[0][0], [150, 49, 100]);
        assert!(face(&png[..png.len() / 2]).is_err());
        assert!(face(b"<html>").is_err());
        let large = encode(128, png::ColorType::Grayscale, &[0; 64 * 128])?;
        assert!(face(&large).is_err());
        Ok(())
    }
    #[test]
    fn only_the_texture_server_is_asked() -> Result<()> {
        let profile = |url: &str| {
            let value = format!(r#"{{"textures":{{"SKIN":{{"url":"{url}"}}}}}}"#);
            let value = STANDARD.encode(value);
            format!(r#"{{"properties":[{{"name":"textures","value":"{value}"}}]}}"#)
        };
        let good = profile("http://textures.minecraft.net/texture/12ab");
        let expected = Some("https://textures.minecraft.net/texture/12ab".into());
        assert_eq!(skin_url(good.as_bytes())?, expected);
        for bad in [
            "http://example.com/texture/12ab",
            "http://textures.minecraft.net@example.com/texture/12ab",
            "http://textures.minecraft.net/texture/../12ab",
            "http://textures.minecraft.net/texture/",
        ] {
            assert!(skin_url(profile(bad).as_bytes()).is_err(), "{bad}");
        }
        assert_eq!(skin_url(br#"{"properties":[]}"#)?, None);
        assert!(valid_name("Steve_1") && !valid_name("../../x") && !valid_name("ab"));
        Ok(())
    }
    #[tokio::test]
    async fn known_faces_are_not_asked_for_again() {
        let (wanted, mut next) = watch::channel(None);
        let cache = LruCache::new(MAX_CACHED);
        let mut faces = Faces {
            cache,
            wanted,
            failed: false,
        };
        faces.select(Some("Steve"));
        assert!(next.has_changed().is_ok_and(|changed| changed));
        assert_eq!(next.borrow_and_update().as_deref(), Some("Steve"));
        let steve = ("Steve".into(), Ok(Some(Box::default())));
        assert!(faces.found(steve).is_none());
        faces.select(Some("steve"));
        assert!(faces.known("STEVE").is_some());
        let alex = || ("Alex".into(), Err(anyhow::anyhow!("offline")));
        assert!(faces.found(alex()).is_some() && faces.found(alex()).is_none());
        faces.select(Some("Alex"));
        // A Bedrock player has no name.
        faces.select(None);
        assert!(next.has_changed().is_ok_and(|changed| !changed));
    }
}
