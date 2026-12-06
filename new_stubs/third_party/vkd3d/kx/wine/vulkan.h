/* KernelEx-NG: the few Vulkan names vkd3d.h mentions. No Vulkan exists on Windows 98; the D3D12/Vulkan
 * parts of vkd3d are not built, only declared. Opaque handles as in the Vulkan headers (32-bit: uint64_t
 * for non-dispatchable handles). */
#ifndef KX_WINE_VULKAN_H
#define KX_WINE_VULKAN_H
#include <stdint.h>
typedef struct VkInstance_T *VkInstance;
typedef struct VkPhysicalDevice_T *VkPhysicalDevice;
typedef struct VkDevice_T *VkDevice;
typedef struct VkQueue_T *VkQueue;
typedef uint64_t VkImage;
typedef int VkFormat;
typedef void (__stdcall *PFN_vkVoidFunction)(void);
typedef PFN_vkVoidFunction (__stdcall *PFN_vkGetInstanceProcAddr)(VkInstance instance, const char *name);
#define VK_KHR_SURFACE_EXTENSION_NAME "VK_KHR_surface"
#define VK_KHR_SWAPCHAIN_EXTENSION_NAME "VK_KHR_swapchain"
#endif
