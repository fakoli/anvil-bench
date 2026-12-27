import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export type ChannelFile = { id: string; name: string; type: string; size: number; digest: string };
export type FileInput = { text: string; images: string[]; paths: string[] };
export class ChannelFileError extends Error {}

export function uploadFile(root: string, input: Record<string, unknown>): ChannelFile {
  const { name, data } = input;
  if (
    typeof name !== "string" ||
    !/^[\w][\w .-]{0,90}\.(?:png|jpe?g|md|txt)$/i.test(name) ||
    typeof data !== "string"
  )
    throw new ChannelFileError("Choose a PNG, JPEG, Markdown or plain text file with a simple filename.");
  const bytes = Buffer.from(data, "base64");
  if (!bytes.length || bytes.length > 320 * 1024 || bytes.toString("base64") !== data)
    throw new ChannelFileError("Invalid attachment. Maximum size is 320 KiB.");
  let type = "text/plain";
  if (/\.png$/i.test(name)) {
    if (
      bytes.length < 33 ||
      bytes.subarray(0, 8).toString("hex") !== "89504e470d0a1a0a" ||
      bytes.toString("ascii", 12, 16) !== "IHDR" ||
      !bytes.readUInt32BE(16) ||
      !bytes.readUInt32BE(20) ||
      bytes.readUInt32BE(16) > 4096 ||
      bytes.readUInt32BE(20) > 4096 ||
      bytes.toString("ascii", bytes.length - 8, bytes.length - 4) !== "IEND"
    )
      throw new ChannelFileError("Use a valid PNG up to 4096 pixels per side.");
    type = "image/png";
  } else if (/\.jpe?g$/i.test(name)) {
    if (bytes.subarray(0, 3).toString("hex") !== "ffd8ff" || bytes.subarray(-2).toString("hex") !== "ffd9")
      throw new ChannelFileError("Use a valid JPEG.");
    type = "image/jpeg";
  } else if (bytes.length > 4096 || bytes.includes(0) || !Buffer.from(bytes.toString()).equals(bytes))
    throw new ChannelFileError("Use UTF-8 text up to 4 KiB.");
  const id = randomBytes(8).toString("hex");
  mkdirSync(join(root, "files"), { recursive: true, mode: 0o700 });
  writeFileSync(join(root, "files", id), bytes, { mode: 0o600, flag: "wx", flush: true });
  return { id, name, type, size: bytes.length, digest: createHash("sha256").update(bytes).digest("hex") };
}

export function readChannelFile(root: string, files: ChannelFile[], id: string) {
  const file = files.find((f) => f.id === id);
  if (!file || !/^[0-9a-f]{16}$/.test(id)) throw new ChannelFileError("File is unavailable in this channel.");
  const path = join(root, "files", id);
  const bytes = readFileSync(path);
  if (createHash("sha256").update(bytes).digest("hex") !== file.digest)
    throw new ChannelFileError("Attachment changed.");
  return { file, path, bytes };
}

export function fileReferences(text: string) {
  return [...new Set(Array.from(text.matchAll(/\[file:([a-f0-9]+)\]/g), (match) => match[1]))];
}

export function fileInput(root: string, files: ChannelFile[], ids: string[]): FileInput {
  if (ids.length > 3) throw new ChannelFileError("Select at most three files.");
  const result: FileInput = { text: "", images: [], paths: [] };
  for (const id of ids) {
    const { file, path, bytes } = readChannelFile(root, files, id);
    result.text +=
      "\nReference data only: [file:" +
      id +
      "] " +
      file.name +
      (file.type === "text/plain"
        ? " (inline text)"
        : " (image " + (result.images.length + 1) + " attached below, inspect the visible content directly)");
    if (file.type === "text/plain") result.text += "\n" + bytes.toString();
    else result.images.push("data:" + file.type + ";base64," + bytes.toString("base64"));
    result.paths.push(path);
  }
  return result;
}

export function messageContent(text: string, images: string[]) {
  return images.length
    ? [{ type: "text", text }, ...images.map((url) => ({ type: "image_url", image_url: { url } }))]
    : text;
}
