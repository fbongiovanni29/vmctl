variable "artifact_path" {
  type    = string
  default = "artifacts/microvm-dev.img"
}

variable "manifest_path" {
  type    = string
  default = "artifacts/microvm-manifest.json"
}

variable "image_name" {
  type    = string
  default = "demo/microvm"
}

variable "image_version" {
  type    = string
  default = "latest"
}

variable "base_image_url" {
  type    = string
  default = "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
}

source "file" "seed" {
  content = "microvm packer seed\n"
  target  = "artifacts/.packer-seed"
}

build {
  name    = "microvm-local"
  sources = ["source.file.seed"]

  provisioner "shell-local" {
    inline = [
      "set -eu",
      "command -v curl >/dev/null",
      "command -v qemu-img >/dev/null",
      "mkdir -p $(dirname ${var.artifact_path}) $(dirname ${var.manifest_path}) .tmp/packer",
      "tmp_qcow=.tmp/packer/base-cloudimg.qcow2",
      "curl -fsSL -o \"$tmp_qcow\" ${var.base_image_url}",
      "qemu-img convert -f qcow2 -O raw \"$tmp_qcow\" ${var.artifact_path}",
      "qemu-img resize ${var.artifact_path} +4G",
      "digest=sha256:$(sha256sum ${var.artifact_path} | awk '{print $1}')",
      "size=$(wc -c < ${var.artifact_path})",
      "cat > ${var.manifest_path} <<EOF\n{\n  \"schemaVersion\": 1,\n  \"mediaType\": \"application/vnd.microvm.manifest.v1+json\",\n  \"name\": \"${var.image_name}\",\n  \"version\": \"${var.image_version}\",\n  \"arch\": \"x86_64\",\n  \"hypervisor\": \"qemu\",\n  \"kernel\": {\n    \"mediaType\": \"application/vnd.microvm.kernel.v1+elf\",\n    \"digest\": \"$digest\",\n    \"size\": $size,\n    \"source\": \"embedded-in-rootfs\"\n  },\n  \"rootfs\": {\n    \"mediaType\": \"application/vnd.microvm.rootfs.v1+img\",\n    \"digest\": \"$digest\",\n    \"size\": $size,\n    \"source\": \"${var.artifact_path}\"\n  },\n  \"boot_args\": [\"console=ttyS0\"]\n}\nEOF",
      "echo built bootable rootfs: ${var.artifact_path}",
      "echo wrote manifest: ${var.manifest_path}"
    ]
  }
}
