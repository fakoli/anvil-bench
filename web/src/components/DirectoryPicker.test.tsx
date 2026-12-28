import { fireEvent, render, screen, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { AnvilApiClient } from "../api";
import { DirectoryPicker } from "./DirectoryPicker";

it("browses, cancels and creates a working directory without leaving the picker", async () => {
  const api = new AnvilApiClient();
  const folders = vi.spyOn(api, "workspaceFolders").mockImplementation(async (parent, name) => ({
    directory: name ? parent + "/" + name : parent,
    folders: parent === "/" ? ["Studio"] : [],
  }));
  const select = vi.fn();
  render(<DirectoryPicker api={api} disabled={false} onSelect={select} />);
  const dialog = screen.getByLabelText("Choose working directory") as HTMLDialogElement;
  dialog.showModal = () => { dialog.open = true; };
  dialog.close = () => { dialog.open = false; fireEvent(dialog, new Event("close")); };
  const browse = screen.getByRole("button", { name: /Browse/ });
  const picker = within(dialog);
  fireEvent.click(browse);
  fireEvent.click(await picker.findByRole("button", { name: "Studio" }));
  await picker.findByText("No subfolders");
  fireEvent.click(picker.getByRole("button", { name: "Cancel" }));
  expect(select).not.toHaveBeenCalled();
  expect(dialog.open).toBe(false);

  fireEvent.click(browse);
  fireEvent.click(await picker.findByRole("button", { name: "Studio" }));
  await picker.findByText("No subfolders");
  fireEvent.click(picker.getByRole("button", { name: /New folder/ }));
  fireEvent.change(picker.getByLabelText("New folder name"), { target: { value: "Launch" } });
  fireEvent.click(picker.getByRole("button", { name: "Create folder" }));
  await picker.findByRole("button", { name: "Launch" });
  expect(folders).toHaveBeenLastCalledWith("/Studio", "Launch", expect.any(AbortSignal));
  expect(select).not.toHaveBeenCalled();
  fireEvent.click(picker.getByRole("button", { name: "Use this folder" }));
  expect(select).toHaveBeenCalledExactlyOnceWith("/Studio/Launch");
  expect(dialog.open).toBe(false);
});
